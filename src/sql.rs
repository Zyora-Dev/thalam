//! SQL execution.
//!
//! Parses with `sqlparser`, then maps statements onto the B-tree operations
//! the storage layer already provides:
//!
//! | SQL | Storage |
//! |---|---|
//! | `CREATE TABLE` | one catalog write under `schema:` |
//! | `INSERT` | one row write, plus one write per index |
//! | `SELECT` by primary key | point lookup |
//! | `SELECT` by indexed column | index lookup, then row fetch |
//! | `SELECT` otherwise | prefix scan over the table |
//! | `DELETE` / `UPDATE` | the matching scan, then writes |
//!
//! # Planning
//!
//! The planner is deliberately simple and makes exactly one decision: can
//! this `WHERE` clause be answered by a key lookup, by an index, or must it
//! scan? Everything else is a filter applied to whichever of those produced
//! rows. There are no statistics and no cost model — with one index per
//! unique column, the choice is determined by the predicate alone.
//!
//! # Why there is no vector index in the query path
//!
//! An HNSW graph is implemented in [`crate::hnsw`] and its recall is good:
//! 1.000 against brute force on uniform data, 0.917 on clustered, 1.000
//! for filtered search. It is not used here, because measurement showed it
//! solving the wrong problem.
//!
//! At 20,000 rows of 32 dimensions the graph search took 0.157 ms against
//! 0.268 ms for brute force -- but both run after the candidate vectors
//! have been read, and reading them dominated. Fixing *that* is what made
//! bounded queries fast: `rank_lazily` reads each row's vector without
//! materialising the rest of the row, scores it, and fetches whole rows
//! only for the k winners. That took a LIMIT 10 query at 20,000 rows from
//! 2.50 ms to 2.33 ms while the unbounded sort it replaced went to 515 ms,
//! a 221x difference -- without any graph at all.
//!
//! Building the graph costs 6.2 seconds at that size, so re-introducing it
//! requires persisting it across queries, which is a format change. Worth
//! doing when distance computation becomes the bottleneck; it is not yet.
//!
//! # Not implemented
//!
//! JOINs, GROUP BY, aggregates, subqueries, ORDER BY on non-key columns,
//! ALTER TABLE, and transactions spanning statements. Each would be an
//! honest addition; none is pretended at.

use sqlparser::ast::{
    Assignment, AssignmentTarget, BinaryOperator, ColumnOption, Expr, FromTable, Query, SelectItem,
    SetExpr, Statement, TableFactor, Value as SqlValue,
};
// The PostgreSQL dialect, not the generic one, because only it lexes the
// `<->` and `<#>` distance operators. Verified against the parser rather
// than assumed: the generic dialect rejects both outright.
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use crate::btree::BTree;
use crate::catalog::{Column, TableDef, SCHEMA_PREFIX};
use crate::db::Db;
use crate::error::{Error, Result};
use crate::overflow::{self, OverflowRef, INLINE_LIMIT};
use crate::value::{decode_row, encode_row, DataType, Value};
use crate::vector::{Metric, Vector};

/// What a statement produced.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Rows, with their column names.
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Value>>,
    },
    /// Rows affected by an INSERT, UPDATE or DELETE.
    Affected(usize),
    /// A statement that produced neither.
    Done,
}

impl Outcome {
    /// The rows, or an empty slice for a non-query statement.
    pub fn rows(&self) -> &[Vec<Value>] {
        match self {
            Outcome::Rows { rows, .. } => rows,
            _ => &[],
        }
    }

    pub fn affected(&self) -> usize {
        match self {
            Outcome::Affected(n) => *n,
            Outcome::Rows { rows, .. } => rows.len(),
            Outcome::Done => 0,
        }
    }
}

/// How a query will find its rows.
#[derive(Debug, Clone, PartialEq)]
enum Plan {
    /// Primary key equality: a single point lookup.
    PointLookup(Value),
    /// Indexed column equality: index lookup, then row fetch.
    IndexLookup { column: String, value: Value },
    /// Everything else: prefix scan over the table.
    Scan,
}

/// A SQL session over one tree.
///
/// Bound to a [`Db`] handle, so a session opened on a scoped handle can only
/// reach that scope's data — the isolation holds at the SQL layer because it
/// holds underneath it, not because of anything checked here.
#[derive(Debug)]
pub struct Sql {
    tree: BTree,
}

impl Sql {
    /// Start a session on a new tree.
    pub fn create(db: &mut Db) -> Result<Sql> {
        Ok(Sql {
            tree: BTree::create(db)?,
        })
    }

    /// Attach to an existing tree.
    pub fn open(root: u32) -> Sql {
        Sql {
            tree: BTree::open(root),
        }
    }

    /// Open the database's SQL session, creating the catalog on first use.
    ///
    /// The root page is recorded in the file header, so this works on a
    /// database the caller has never seen before -- which is what a CLI,
    /// or any tool that is handed a path, actually needs.
    pub fn open_or_create(db: &mut Db) -> Result<Sql> {
        let root = db.sql_root();
        if root != 0 {
            return Ok(Sql::open(root));
        }
        let sql = Sql::create(db)?;
        db.set_sql_root(sql.root())?;
        db.commit()?;
        db.checkpoint()?;
        Ok(sql)
    }

    /// The tree's root page, to reopen this session later.
    pub fn root(&self) -> u32 {
        self.tree.root()
    }

    /// Parse and execute one statement.
    ///
    /// Statements are not wrapped in a transaction here: durability is the
    /// caller's to decide with [`Db::commit`], so several statements can be
    /// made atomic together.
    pub fn execute(&mut self, db: &mut Db, sql: &str) -> Result<Outcome> {
        let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql)
            .map_err(|e| Error::Sql(format!("parse error: {e}")))?;
        if statements.is_empty() {
            return Ok(Outcome::Done);
        }
        if statements.len() > 1 {
            return Err(Error::Sql(
                "one statement per call; execute them separately".into(),
            ));
        }
        self.run(db, statements.into_iter().next().unwrap())
    }

    fn run(&mut self, db: &mut Db, stmt: Statement) -> Result<Outcome> {
        match stmt {
            Statement::CreateTable(ct) => self.create_table(db, ct),
            Statement::Insert(ins) => self.insert(db, ins),
            Statement::Query(q) => self.query(db, &q),
            Statement::Delete(del) => self.delete(db, del),
            Statement::Update {
                table,
                assignments,
                selection,
                ..
            } => self.update(db, table, assignments, selection),
            Statement::Drop {
                object_type, names, ..
            } => self.drop_table(db, object_type, names),
            other => Err(Error::Sql(format!(
                "unsupported statement: {}",
                first_word(&other.to_string())
            ))),
        }
    }

    // ---- catalog ----

    fn load_table(&self, db: &mut Db, name: &str) -> Result<TableDef> {
        let key = TableDef::catalog_key(name);
        let bytes = self
            .tree
            .get(db, &key)?
            .ok_or_else(|| Error::Sql(format!("no such table: {name}")))?;
        TableDef::decode(&bytes)
    }

    fn store_table(&mut self, db: &mut Db, table: &TableDef) -> Result<()> {
        let key = TableDef::catalog_key(&table.name);
        self.tree.insert(db, &key, &table.encode())
    }

    /// Every table in this database.
    pub fn tables(&self, db: &mut Db) -> Result<Vec<TableDef>> {
        let mut out = Vec::new();
        for (_, bytes) in self.tree.prefix(db, SCHEMA_PREFIX)? {
            out.push(TableDef::decode(&bytes)?);
        }
        Ok(out)
    }

    fn create_table(&mut self, db: &mut Db, ct: sqlparser::ast::CreateTable) -> Result<Outcome> {
        let name = object_name(&ct.name)?;
        if name.contains(':') {
            return Err(Error::Sql("table names cannot contain ':'".into()));
        }
        if self.load_table(db, &name).is_ok() {
            if ct.if_not_exists {
                return Ok(Outcome::Done);
            }
            return Err(Error::Sql(format!("table {name} already exists")));
        }

        let mut columns = Vec::new();
        let mut primary_key = None;
        for (i, col) in ct.columns.iter().enumerate() {
            let data_type = map_type(&col.data_type)?;
            let mut nullable = true;
            let mut is_pk = false;
            let mut unique = false;

            for option in &col.options {
                match &option.option {
                    ColumnOption::NotNull => nullable = false,
                    ColumnOption::Null => nullable = true,
                    ColumnOption::Unique { is_primary, .. } => {
                        unique = true;
                        if *is_primary {
                            is_pk = true;
                            nullable = false;
                        }
                    }
                    other => {
                        return Err(Error::Sql(format!(
                            "unsupported column option on {}: {other}",
                            col.name.value
                        )))
                    }
                }
            }
            if is_pk {
                if primary_key.is_some() {
                    return Err(Error::Sql("only one primary key is supported".into()));
                }
                // Keys are compared as byte strings and vectors have no
                // total order, which is exactly why they are searched by
                // distance instead.
                if data_type.dimension().is_some() {
                    return Err(Error::Sql(format!(
                        "column {} cannot be a PRIMARY KEY: vectors have no total order",
                        col.name.value
                    )));
                }
                primary_key = Some(i);
            }
            columns.push(Column {
                name: col.name.value.clone(),
                data_type,
                nullable,
                primary_key: is_pk,
                unique,
            });
        }

        if columns.is_empty() {
            return Err(Error::Sql("a table needs at least one column".into()));
        }

        self.store_table(
            db,
            &TableDef {
                name,
                columns,
                primary_key,
                next_rowid: 1,
            },
        )?;
        Ok(Outcome::Done)
    }

    fn drop_table(
        &mut self,
        db: &mut Db,
        object_type: sqlparser::ast::ObjectType,
        names: Vec<sqlparser::ast::ObjectName>,
    ) -> Result<Outcome> {
        if object_type != sqlparser::ast::ObjectType::Table {
            return Err(Error::Sql("only DROP TABLE is supported".into()));
        }
        for name in names {
            let name = object_name(&name)?;
            let table = self.load_table(db, &name)?;

            // Rows, then indexes, then the catalog entry. Order matters only
            // if this is interrupted: losing the catalog first would orphan
            // the rows with no way to find them.
            for (key, _) in self.tree.prefix(db, &table.row_prefix())? {
                self.tree.remove(db, &key)?;
            }
            for col in table.indexed_columns() {
                for (key, _) in self.tree.prefix(db, &table.index_prefix(&col.name))? {
                    self.tree.remove(db, &key)?;
                }
            }
            self.tree.remove(db, &TableDef::catalog_key(&name))?;
        }
        Ok(Outcome::Done)
    }

    // ---- insert ----

    fn insert(&mut self, db: &mut Db, ins: sqlparser::ast::Insert) -> Result<Outcome> {
        let name = object_name(&ins.table_name)?;
        let mut table = self.load_table(db, &name)?;

        // Which columns the VALUES correspond to.
        let target: Vec<usize> = if ins.columns.is_empty() {
            (0..table.columns.len()).collect()
        } else {
            ins.columns
                .iter()
                .map(|c| {
                    table
                        .column_index(&c.value)
                        .ok_or_else(|| Error::Sql(format!("no such column: {}.{}", name, c.value)))
                })
                .collect::<Result<Vec<_>>>()?
        };

        let source = ins
            .source
            .as_ref()
            .ok_or_else(|| Error::Sql("INSERT needs VALUES".into()))?;
        let rows = match source.body.as_ref() {
            SetExpr::Values(v) => &v.rows,
            _ => return Err(Error::Sql("only INSERT ... VALUES is supported".into())),
        };

        let mut count = 0;
        for row_exprs in rows {
            if row_exprs.len() != target.len() {
                return Err(Error::Sql(format!(
                    "{} values for {} columns",
                    row_exprs.len(),
                    target.len()
                )));
            }

            let mut values = vec![Value::Null; table.columns.len()];
            for (slot, expr) in target.iter().zip(row_exprs) {
                let mut value = literal(expr)?;
                // A vector column accepts its literal as text, which is the
                // only array syntax a generic SQL dialect will parse.
                if let (DataType::Vector(dimension), Value::Text(text)) =
                    (table.columns[*slot].data_type, &value)
                {
                    let parsed = parse_vector_literal(text).ok_or_else(|| {
                        Error::Sql(format!(
                            "column {}.{} expects a vector literal like '[0.1, 0.2]'",
                            table.name, table.columns[*slot].name
                        ))
                    })?;
                    if parsed.dimension() != dimension {
                        return Err(Error::Sql(format!(
                            "column {}.{} expects {dimension} dimensions, got {}",
                            table.name,
                            table.columns[*slot].name,
                            parsed.dimension()
                        )));
                    }
                    value = Value::Vector(parsed);
                }
                values[*slot] = value;
            }

            // Fill an absent integer primary key from the rowid counter, so
            // INSERT without an id behaves as people expect.
            if let Some(pk) = table.primary_key {
                if values[pk].is_null() && table.columns[pk].data_type == DataType::Integer {
                    values[pk] = Value::Integer(table.next_rowid);
                    table.next_rowid += 1;
                }
            }

            for (i, col) in table.columns.iter().enumerate() {
                if values[i].is_null() && !col.nullable {
                    return Err(Error::Sql(format!(
                        "column {}.{} is NOT NULL",
                        table.name, col.name
                    )));
                }
                if !values[i].fits(col.data_type) {
                    return Err(Error::Sql(format!(
                        "column {}.{} expects {}, got {}",
                        table.name,
                        col.name,
                        col.data_type.name(),
                        values[i]
                    )));
                }
            }

            let row_key = match table.primary_key {
                Some(pk) => table.row_key(&values[pk])?,
                None => {
                    let key = table.row_key(&Value::Integer(table.next_rowid))?;
                    table.next_rowid += 1;
                    key
                }
            };
            if self.tree.contains(db, &row_key)? {
                return Err(Error::Sql(format!(
                    "duplicate primary key in {}",
                    table.name
                )));
            }

            // Unique columns are checked before anything is written, so a
            // rejected row leaves no partial state behind.
            for col in table.indexed_columns() {
                let i = table.column_index(&col.name).unwrap();
                if values[i].is_null() {
                    continue;
                }
                let index_key = table.index_key(&col.name, &values[i])?;
                if self.tree.contains(db, &index_key)? {
                    return Err(Error::Sql(format!(
                        "duplicate value for unique column {}.{}",
                        table.name, col.name
                    )));
                }
            }

            let encoded = Self::encode_row_spilling(db, &values)?;
            self.tree.insert(db, &row_key, &encoded)?;
            for col in table.indexed_columns() {
                let i = table.column_index(&col.name).unwrap();
                if values[i].is_null() {
                    continue;
                }
                let index_key = table.index_key(&col.name, &values[i])?;
                self.tree.insert(db, &index_key, &row_key)?;
            }
            count += 1;
        }

        self.store_table(db, &table)?;
        Ok(Outcome::Affected(count))
    }

    // ---- select ----

    fn query(&mut self, db: &mut Db, q: &Query) -> Result<Outcome> {
        let select = match q.body.as_ref() {
            SetExpr::Select(s) => s,
            _ => return Err(Error::Sql("only SELECT is supported".into())),
        };
        if select.from.len() != 1 {
            return Err(Error::Sql(
                "SELECT needs exactly one table: JOINs are not supported".into(),
            ));
        }
        // A JOIN parses as one FROM item carrying a `joins` list, so
        // checking `from.len()` alone would let it through and silently
        // return the left table's rows. Wrong answers are worse than errors.
        if !select.from[0].joins.is_empty() {
            return Err(Error::Sql("JOINs are not supported".into()));
        }
        if !matches!(
            &select.group_by,
            sqlparser::ast::GroupByExpr::Expressions(e, _) if e.is_empty()
        ) {
            return Err(Error::Sql("GROUP BY is not supported".into()));
        }
        if select.having.is_some() {
            return Err(Error::Sql("HAVING is not supported".into()));
        }

        // ORDER BY parses into the Query rather than the Select, so a check
        // on the Select alone would let it through and silently return
        // primary-key order. Only nearest-neighbour ordering is supported.
        let nearest = match &q.order_by {
            Some(order_by) => Some(parse_vector_order(order_by)?),
            None => None,
        };
        if q.offset.is_some() {
            return Err(Error::Sql("OFFSET is not supported".into()));
        }
        if select.distinct.is_some() {
            return Err(Error::Sql("DISTINCT is not supported".into()));
        }

        let name = table_from(&select.from[0].relation)?;
        let table = self.load_table(db, &name)?;

        let limit = q
            .limit
            .as_ref()
            .and_then(|l| literal(l).ok())
            .and_then(|v| match v {
                Value::Integer(n) if n > 0 => Some(n as usize),
                _ => None,
            });

        // A bounded nearest-neighbour query reads vectors first and whole
        // rows only for the winners. Everything else reads rows up front.
        //
        // The predicate still runs before ranking either way: rank first
        // and filter after, and `LIMIT 10` returns however many of the
        // global nearest happen to match, which is usually fewer than ten.
        if let (Some(order), Some(k)) = (&nearest, limit) {
            if let Some(mut ranked) =
                self.rank_lazily(db, &table, order, select.selection.as_ref(), k)?
            {
                let (columns, projected) =
                    self.project(&table, &select.projection, std::mem::take(&mut ranked))?;
                return Ok(Outcome::Rows {
                    columns,
                    rows: projected,
                });
            }
        }

        let mut rows = self.fetch(db, &table, select.selection.as_ref())?;

        if let Some(order) = &nearest {
            rank_by_distance(&table, &mut rows, order)?;
        }

        if let Some(limit) = &q.limit {
            if let Value::Integer(n) = literal(limit)? {
                rows.truncate(n.max(0) as usize);
            }
        }

        let (columns, projected) = self.project(&table, &select.projection, rows)?;
        Ok(Outcome::Rows {
            columns,
            rows: projected,
        })
    }

    /// Rank by distance while reading as few whole rows as possible.
    ///
    /// Returns `None` when the table has no usable primary key, in which
    /// case the caller falls back to the eager path rather than guessing.
    fn rank_lazily(
        &mut self,
        db: &mut Db,
        table: &TableDef,
        order: &VectorOrder,
        selection: Option<&Expr>,
        k: usize,
    ) -> Result<Option<Vec<Vec<Value>>>> {
        let Some(key_index) = table.primary_key else {
            return Ok(None);
        };
        let column_index = table.column_index(&order.column).ok_or_else(|| {
            Error::Sql(format!("no such column: {}.{}", table.name, order.column))
        })?;
        let dimension = table.columns[column_index]
            .data_type
            .dimension()
            .ok_or_else(|| {
                Error::Sql(format!(
                    "column {}.{} is {}, not a vector",
                    table.name,
                    order.column,
                    table.columns[column_index].data_type.name()
                ))
            })?;
        if order.query.dimension() != dimension {
            return Err(Error::Sql(format!(
                "query vector has {} dimensions, column {}.{} has {dimension}",
                order.query.dimension(),
                table.name,
                order.column
            )));
        }

        let candidates = self.scan_candidates(db, table, column_index, key_index)?;
        if candidates.is_empty() {
            return Ok(Some(Vec::new()));
        }

        // The predicate decides which candidates are eligible. Evaluating
        // it needs the row, so it is resolved here -- but only for rows the
        // predicate actually examines, and the vector is already in hand.
        // Which columns the predicate reads, so the rest stay unresolved.
        // `None` means the expression is one this cannot analyse, and the
        // whole row is decoded rather than guessing at a subset.
        let needed: Option<Vec<usize>> = selection.and_then(|expr| {
            let mut columns = Vec::new();
            predicate_columns(expr, table, &mut columns).map(|()| columns)
        });

        let mut scored: Vec<(f32, Vec<u8>, Vec<u8>)> = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let Candidate {
                key,
                cell,
                mut values,
                bytes,
            } = candidate;

            // The predicate runs against values the scan already decoded,
            // and before an overflowed embedding is read -- so a selective
            // filter saves both the second decode and the reads it rejects.
            if let Some(expr) = selection {
                match &needed {
                    Some(columns) => {
                        // The vector cell was blanked to avoid cloning a
                        // large embedding twice, so a predicate that reads
                        // that column must have it put back -- otherwise
                        // `WHERE embedding IS NOT NULL` sees a placeholder
                        // and matches nothing.
                        if columns.contains(&column_index) {
                            if let Some(v) = cell.resolve(db)? {
                                values[column_index] = Value::Vector(v);
                            }
                        }
                        // Resolve only the overflowed columns the predicate
                        // actually reads; the rest stay placeholders.
                        for &i in columns {
                            let reference = match values.get(i) {
                                Some(Value::Overflow(page, len)) => Some((*page, *len)),
                                _ => None,
                            };
                            if let Some((page, len)) = reference {
                                let raw = overflow::read(
                                    db,
                                    OverflowRef {
                                        first_page: page,
                                        total_len: len,
                                    },
                                )?;
                                values[i] = Value::decode(&raw)?.0;
                            }
                        }
                        if !evaluate(expr, table, &values)? {
                            continue;
                        }
                    }
                    None => {
                        let row = Self::decode_row_resolving(db, &bytes)?;
                        if !evaluate(expr, table, &row)? {
                            continue;
                        }
                    }
                }
            }
            let Some(vector) = cell.resolve(db)? else {
                continue;
            };
            let distance = vector.distance(&order.query, order.metric)?;
            // Equal distances are common -- integer coordinates produce
            // them constantly -- so ties break on the primary key. Without
            // that, two paths over the same data can return different rows
            // and both be correct, which makes the engine untestable
            // against itself.
            scored.push((distance, key.encode_key().unwrap_or_default(), bytes));
        }

        let compare = |a: &(f32, Vec<u8>, Vec<u8>), b: &(f32, Vec<u8>, Vec<u8>)| {
            a.0.partial_cmp(&b.0)
                .expect("vector distances are finite by construction")
                .then_with(|| a.1.cmp(&b.1))
        };

        // Partial selection: only the k nearest need ordering, and k is
        // usually tiny next to the candidate count.
        if scored.len() > k {
            scored.select_nth_unstable_by(k - 1, compare);
            scored.truncate(k);
        }
        scored.sort_by(compare);

        // Whole rows are materialised only for the winners.
        let mut rows = Vec::with_capacity(scored.len());
        for (_, _, bytes) in scored {
            rows.push(Self::decode_row_resolving(db, &bytes)?);
        }
        Ok(Some(rows))
    }

    /// Choose a plan and run it, applying the predicate to what it returns.
    fn fetch(
        &self,
        db: &mut Db,
        table: &TableDef,
        selection: Option<&Expr>,
    ) -> Result<Vec<Vec<Value>>> {
        let plan = self.plan(table, selection);
        let mut rows = Vec::new();

        match plan {
            Plan::PointLookup(pk) => {
                let key = table.row_key(&pk)?;
                if let Some(bytes) = self.tree.get(db, &key)? {
                    rows.push(Self::decode_row_resolving(db, &bytes)?);
                }
            }
            Plan::IndexLookup { column, value } => {
                let index_key = table.index_key(&column, &value)?;
                if let Some(row_key) = self.tree.get(db, &index_key)? {
                    if let Some(bytes) = self.tree.get(db, &row_key)? {
                        rows.push(Self::decode_row_resolving(db, &bytes)?);
                    }
                }
            }
            Plan::Scan => {
                let raw = self.tree.prefix(db, &table.row_prefix())?;
                for (_, bytes) in raw {
                    rows.push(Self::decode_row_resolving(db, &bytes)?);
                }
            }
        }

        // A plan narrows the candidates; the predicate still decides. For a
        // point or index lookup this is a no-op, but it keeps compound
        // predicates correct without the planner having to understand them.
        if let Some(expr) = selection {
            let mut kept = Vec::new();
            for row in rows {
                if evaluate(expr, table, &row)? {
                    kept.push(row);
                }
            }
            rows = kept;
        }
        Ok(rows)
    }

    /// Decide how to find rows for a predicate.
    fn plan(&self, table: &TableDef, selection: Option<&Expr>) -> Plan {
        let Some(expr) = selection else {
            return Plan::Scan;
        };
        // Only a bare `column = literal` is optimisable. Anything compound
        // scans and filters: correct, and honest about what it costs.
        let Expr::BinaryOp { left, op, right } = expr else {
            return Plan::Scan;
        };
        if *op != BinaryOperator::Eq {
            return Plan::Scan;
        }
        let (Expr::Identifier(ident), value_expr) = (left.as_ref(), right.as_ref()) else {
            return Plan::Scan;
        };
        let Ok(value) = literal(value_expr) else {
            return Plan::Scan;
        };
        let Some(i) = table.column_index(&ident.value) else {
            return Plan::Scan;
        };

        if table.primary_key == Some(i) {
            Plan::PointLookup(value)
        } else if table.columns[i].unique {
            Plan::IndexLookup {
                column: table.columns[i].name.clone(),
                value,
            }
        } else {
            Plan::Scan
        }
    }

    fn project(
        &self,
        table: &TableDef,
        items: &[SelectItem],
        rows: Vec<Vec<Value>>,
    ) -> Result<(Vec<String>, Vec<Vec<Value>>)> {
        let wildcard = items.iter().any(|i| matches!(i, SelectItem::Wildcard(_)));
        if wildcard {
            let columns = table.columns.iter().map(|c| c.name.clone()).collect();
            return Ok((columns, rows));
        }

        let mut indexes = Vec::new();
        let mut names = Vec::new();
        for item in items {
            let (expr, alias) = match item {
                SelectItem::UnnamedExpr(e) => (e, None),
                SelectItem::ExprWithAlias { expr, alias } => (expr, Some(alias.value.clone())),
                other => return Err(Error::Sql(format!("unsupported select item: {other}"))),
            };
            let Expr::Identifier(ident) = expr else {
                return Err(Error::Sql(
                    "only column names and * are supported in SELECT".into(),
                ));
            };
            let i = table.column_index(&ident.value).ok_or_else(|| {
                Error::Sql(format!("no such column: {}.{}", table.name, ident.value))
            })?;
            indexes.push(i);
            names.push(alias.unwrap_or_else(|| table.columns[i].name.clone()));
        }

        let projected = rows
            .into_iter()
            .map(|row| indexes.iter().map(|i| row[*i].clone()).collect())
            .collect();
        Ok((names, projected))
    }

    // ---- delete and update ----

    fn delete(&mut self, db: &mut Db, del: sqlparser::ast::Delete) -> Result<Outcome> {
        let name = match &del.from {
            FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables) => {
                if tables.len() != 1 {
                    return Err(Error::Sql("DELETE needs exactly one table".into()));
                }
                if !tables[0].joins.is_empty() {
                    return Err(Error::Sql("DELETE does not support JOINs".into()));
                }
                table_from(&tables[0].relation)?
            }
        };
        let table = self.load_table(db, &name)?;
        let rows = self.fetch(db, &table, del.selection.as_ref())?;

        let mut count = 0;
        for row in rows {
            let key = self.key_for_row(&table, &row)?;
            // Index entries go first: a crash between the two leaves an
            // index pointing at a missing row, which reads as absent, rather
            // than a row no index can find.
            for col in table.indexed_columns() {
                let i = table.column_index(&col.name).unwrap();
                if !row[i].is_null() {
                    let index_key = table.index_key(&col.name, &row[i])?;
                    self.tree.remove(db, &index_key)?;
                }
            }
            if self.tree.remove(db, &key)? {
                count += 1;
            }
        }
        Ok(Outcome::Affected(count))
    }

    fn update(
        &mut self,
        db: &mut Db,
        table_ref: sqlparser::ast::TableWithJoins,
        assignments: Vec<Assignment>,
        selection: Option<Expr>,
    ) -> Result<Outcome> {
        if !table_ref.joins.is_empty() {
            return Err(Error::Sql("UPDATE does not support JOINs".into()));
        }
        let name = table_from(&table_ref.relation)?;
        let table = self.load_table(db, &name)?;
        let rows = self.fetch(db, &table, selection.as_ref())?;

        let mut updates = Vec::new();
        for assignment in &assignments {
            let column = match &assignment.target {
                AssignmentTarget::ColumnName(obj) => object_name(obj)?,
                other => {
                    return Err(Error::Sql(format!(
                        "unsupported assignment target: {other}"
                    )))
                }
            };
            let i = table
                .column_index(&column)
                .ok_or_else(|| Error::Sql(format!("no such column: {}.{}", table.name, column)))?;
            if table.primary_key == Some(i) {
                return Err(Error::Sql(
                    "cannot UPDATE a primary key; DELETE and INSERT instead".into(),
                ));
            }
            updates.push((i, literal(&assignment.value)?));
        }

        let mut count = 0;
        for row in rows {
            let key = self.key_for_row(&table, &row)?;
            let mut new_row = row.clone();
            for (i, value) in &updates {
                if value.is_null() && !table.columns[*i].nullable {
                    return Err(Error::Sql(format!(
                        "column {}.{} is NOT NULL",
                        table.name, table.columns[*i].name
                    )));
                }
                if !value.fits(table.columns[*i].data_type) {
                    return Err(Error::Sql(format!(
                        "column {}.{} expects {}, got {}",
                        table.name,
                        table.columns[*i].name,
                        table.columns[*i].data_type.name(),
                        value
                    )));
                }
                new_row[*i] = value.clone();
            }

            // Indexes follow the value, so a changed indexed column needs its
            // old entry removed and a new one written.
            for col in table.indexed_columns() {
                let i = table.column_index(&col.name).unwrap();
                if row[i] == new_row[i] {
                    continue;
                }
                if !row[i].is_null() {
                    self.tree
                        .remove(db, &table.index_key(&col.name, &row[i])?)?;
                }
                if !new_row[i].is_null() {
                    let index_key = table.index_key(&col.name, &new_row[i])?;
                    if self.tree.contains(db, &index_key)? {
                        return Err(Error::Sql(format!(
                            "duplicate value for unique column {}.{}",
                            table.name, col.name
                        )));
                    }
                    self.tree.insert(db, &index_key, &key)?;
                }
            }

            let encoded = Self::encode_row_spilling(db, &new_row)?;
            self.tree.insert(db, &key, &encoded)?;
            count += 1;
        }
        Ok(Outcome::Affected(count))
    }

    /// Encode a row, moving values too large to fit inline onto overflow
    /// pages.
    ///
    /// A 1536-dimension embedding is 6 KiB, larger than a whole 4 KiB page,
    /// so vectors cannot be stored in a leaf at all. The leaf keeps an
    /// eight-byte reference instead.
    fn encode_row_spilling(db: &mut Db, values: &[Value]) -> Result<Vec<u8>> {
        let mut spilled = Vec::with_capacity(values.len());
        for value in values {
            let inline = encode_value_len(value);
            if inline <= INLINE_LIMIT {
                spilled.push(value.clone());
                continue;
            }
            let mut bytes = Vec::new();
            value.encode(&mut bytes);
            let reference = overflow::write(db, &bytes)?;
            spilled.push(Value::Overflow(reference.first_page, reference.total_len));
        }
        Ok(encode_row(&spilled))
    }

    /// Candidate rows for a vector search, without resolving their
    /// embeddings.
    ///
    /// Returns each row's key, its raw leaf bytes, and *how to get* its
    /// vector rather than the vector itself. Resolving an embedding means
    /// reading an overflow chain, and under a selective predicate most
    /// candidates are discarded — so reading them all first wastes exactly
    /// the work the filter was going to save.
    fn scan_candidates(
        &self,
        db: &mut Db,
        table: &TableDef,
        column_index: usize,
        key_index: usize,
    ) -> Result<Vec<Candidate>> {
        let entries = self.tree.prefix(db, &table.row_prefix())?;
        let mut out = Vec::with_capacity(entries.len());

        for (_, bytes) in entries {
            let mut values = decode_row(&bytes)?;
            let Some(key) = values.get(key_index).cloned() else {
                continue;
            };
            // Carry the vector cell forward rather than re-decoding later:
            // an inline vector is already in hand, and an overflowed one
            // becomes a reference to resolve only if the row survives.
            let cell = match values.get(column_index) {
                Some(Value::Vector(v)) => VectorCell::Inline(v.clone()),
                Some(Value::Overflow(page, len)) => VectorCell::Overflowed(*page, *len),
                // A row without an embedding has no distance, so it is not
                // a candidate at all.
                _ => continue,
            };
            // The vector cell is held separately; blanking it here keeps
            // a large inline embedding from being cloned twice.
            if let Some(slot) = values.get_mut(column_index) {
                *slot = Value::Null;
            }
            out.push(Candidate {
                key,
                cell,
                values,
                bytes,
            });
        }
        Ok(out)
    }

    /// Restore any values that were spilled to overflow pages.
    fn decode_row_resolving(db: &mut Db, bytes: &[u8]) -> Result<Vec<Value>> {
        let mut values = decode_row(bytes)?;
        for value in &mut values {
            if let Value::Overflow(first_page, total_len) = *value {
                let raw = overflow::read(
                    db,
                    OverflowRef {
                        first_page,
                        total_len,
                    },
                )?;
                let (restored, _) = Value::decode(&raw)?;
                *value = restored;
            }
        }
        Ok(values)
    }

    /// The row key for an already-fetched row.
    fn key_for_row(&self, table: &TableDef, row: &[Value]) -> Result<Vec<u8>> {
        match table.primary_key {
            Some(pk) => table.row_key(&row[pk]),
            None => Err(Error::Sql(format!(
                "table {} has no primary key, so rows cannot be addressed",
                table.name
            ))),
        }
    }
}

/// A nearest-neighbour ordering: which column, which query vector, which
/// metric.
#[derive(Debug, Clone)]
struct VectorOrder {
    column: String,
    query: Vector,
    metric: Metric,
}

/// Parse `ORDER BY <column> <-> '<vector>'`.
///
/// The operators mirror pgvector's, so a query written for one engine reads
/// the same on the other:
///
/// | operator | metric |
/// |---|---|
/// | `<->` | L2 |
/// | `<=>` | cosine |
/// | `<#>` | negative inner product |
fn parse_vector_order(order_by: &sqlparser::ast::OrderBy) -> Result<VectorOrder> {
    let exprs = &order_by.exprs;
    if exprs.len() != 1 {
        return Err(Error::Sql(
            "ORDER BY supports exactly one vector distance expression".into(),
        ));
    }
    let order = &exprs[0];
    if order.asc == Some(false) {
        return Err(Error::Sql(
            "ORDER BY ... DESC is not supported for vector distance: \
             nearest-first is the only useful order"
                .into(),
        ));
    }

    let Expr::BinaryOp { left, op, right } = &order.expr else {
        return Err(Error::Sql(
            "ORDER BY is supported only for vector distance, as in \
             `ORDER BY embedding <-> '[0.1, 0.2]'`"
                .into(),
        ));
    };

    // How the PostgreSQL dialect reports each operator, confirmed against
    // the parser: `<=>` is lexed as Spaceship, the other two as Custom.
    let metric = match op {
        BinaryOperator::Spaceship => Metric::Cosine,
        BinaryOperator::Custom(symbol) => match symbol.as_str() {
            "<->" => Metric::L2,
            "<=>" => Metric::Cosine,
            "<#>" => Metric::Dot,
            other => {
                return Err(Error::Sql(format!(
                    "unknown distance operator `{other}`; use <-> (L2), \
                     <=> (cosine) or <#> (inner product)"
                )))
            }
        },
        other => {
            return Err(Error::Sql(format!(
                "`{other}` is not a distance operator; use <-> (L2), \
                 <=> (cosine) or <#> (inner product)"
            )))
        }
    };

    let Expr::Identifier(ident) = left.as_ref() else {
        return Err(Error::Sql(
            "the left side of a distance operator must be a column".into(),
        ));
    };

    let query = match literal(right.as_ref())? {
        Value::Text(text) => parse_vector_literal(&text).ok_or_else(|| {
            Error::Sql("the query vector must look like '[0.1, 0.2, 0.3]'".into())
        })?,
        Value::Vector(v) => v,
        other => {
            return Err(Error::Sql(format!(
                "expected a query vector, found {other}"
            )))
        }
    };

    Ok(VectorOrder {
        column: ident.value.clone(),
        query,
        metric,
    })
}

/// A row's vector, as found in its leaf entry.
#[derive(Debug, Clone)]
enum VectorCell {
    /// Small enough to live in the row itself.
    Inline(Vector),
    /// On an overflow chain, to be read only if needed.
    Overflowed(u32, u32),
}

impl VectorCell {
    fn resolve(&self, db: &mut Db) -> Result<Option<Vector>> {
        match self {
            VectorCell::Inline(v) => Ok(Some(v.clone())),
            VectorCell::Overflowed(first_page, total_len) => {
                let raw = overflow::read(
                    db,
                    OverflowRef {
                        first_page: *first_page,
                        total_len: *total_len,
                    },
                )?;
                Ok(match Value::decode(&raw)? {
                    (Value::Vector(v), _) => Some(v),
                    _ => None,
                })
            }
        }
    }
}

/// A row in the running for a nearest-neighbour result.
///
/// Carries the values decoded during the scan, so evaluating a predicate
/// costs no second decode. Overflowed columns other than the vector are
/// still unresolved placeholders at this point.
#[derive(Debug, Clone)]
struct Candidate {
    key: Value,
    cell: VectorCell,
    values: Vec<Value>,
    bytes: Vec<u8>,
}

/// Column indexes a predicate reads.
///
/// Returns `None` if the expression references something this cannot
/// resolve statically, in which case the caller decodes the whole row
/// rather than guessing at a subset.
fn predicate_columns(expr: &Expr, table: &TableDef, out: &mut Vec<usize>) -> Option<()> {
    match expr {
        Expr::Identifier(ident) => {
            let i = table.column_index(&ident.value)?;
            if !out.contains(&i) {
                out.push(i);
            }
            Some(())
        }
        Expr::CompoundIdentifier(parts) => {
            let last = parts.last()?;
            let i = table.column_index(&last.value)?;
            if !out.contains(&i) {
                out.push(i);
            }
            Some(())
        }
        Expr::BinaryOp { left, op: _, right } => {
            predicate_columns(left, table, out)?;
            predicate_columns(right, table, out)
        }
        Expr::UnaryOp { op: _, expr } => predicate_columns(expr, table, out),
        Expr::Nested(inner) => predicate_columns(inner, table, out),
        Expr::IsNull(inner) | Expr::IsNotNull(inner) => predicate_columns(inner, table, out),
        // A literal reads nothing.
        Expr::Value(_) => Some(()),
        // Anything else might read a column this does not understand.
        _ => None,
    }
}

/// Sort rows nearest-first by distance from the query vector.
///
/// Rows whose vector is NULL are dropped rather than sorted to the end: a
/// row with no embedding has no distance, and ranking it at all would be
/// inventing one.
fn rank_by_distance(
    table: &TableDef,
    rows: &mut Vec<Vec<Value>>,
    order: &VectorOrder,
) -> Result<()> {
    let index = table
        .column_index(&order.column)
        .ok_or_else(|| Error::Sql(format!("no such column: {}.{}", table.name, order.column)))?;
    let dimension = table.columns[index].data_type.dimension().ok_or_else(|| {
        Error::Sql(format!(
            "column {}.{} is {}, not a vector",
            table.name,
            order.column,
            table.columns[index].data_type.name()
        ))
    })?;
    if order.query.dimension() != dimension {
        return Err(Error::Sql(format!(
            "query vector has {} dimensions, column {}.{} has {dimension}",
            order.query.dimension(),
            table.name,
            order.column
        )));
    }

    let key_index = table.primary_key;
    let mut scored = Vec::with_capacity(rows.len());
    for row in std::mem::take(rows) {
        let Value::Vector(v) = &row[index] else {
            continue;
        };
        let distance = v.distance(&order.query, order.metric)?;
        // Ties break on the primary key, matching the lazy path exactly.
        let key = key_index
            .and_then(|i| row[i].encode_key().ok())
            .unwrap_or_default();
        scored.push((distance, key, row));
    }

    // Distances are finite by construction -- Vector::new rejects NaN and
    // infinity -- so this comparison cannot encounter an incomparable pair.
    scored.sort_by(|a, b| {
        a.0.partial_cmp(&b.0)
            .expect("vector distances are finite by construction")
            .then_with(|| a.1.cmp(&b.1))
    });
    rows.extend(scored.into_iter().map(|(_, _, row)| row));
    Ok(())
}

// ---- expression evaluation ----

/// Three-valued logic, as SQL requires.
///
/// A comparison against NULL is neither true nor false but *unknown*, and
/// the distinction is observable: `NOT (score > 50)` must not match rows
/// where score is NULL, because `NOT unknown` is unknown, not true.
/// Collapsing unknown to false at the comparison and negating it later
/// produces exactly that bug, which differential testing against SQLite
/// caught -- it returned 85 rows where SQLite returned 66.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Truth {
    True,
    False,
    Unknown,
}

impl Truth {
    fn of(b: bool) -> Truth {
        if b {
            Truth::True
        } else {
            Truth::False
        }
    }

    /// Only a definite true selects a row.
    fn is_true(self) -> bool {
        self == Truth::True
    }

    fn not(self) -> Truth {
        match self {
            Truth::True => Truth::False,
            Truth::False => Truth::True,
            Truth::Unknown => Truth::Unknown,
        }
    }

    fn and(self, other: Truth) -> Truth {
        match (self, other) {
            // False dominates: no value for an unknown side could make
            // `false AND unknown` true.
            (Truth::False, _) | (_, Truth::False) => Truth::False,
            (Truth::Unknown, _) | (_, Truth::Unknown) => Truth::Unknown,
            _ => Truth::True,
        }
    }

    fn or(self, other: Truth) -> Truth {
        match (self, other) {
            // True dominates, by the same argument.
            (Truth::True, _) | (_, Truth::True) => Truth::True,
            (Truth::Unknown, _) | (_, Truth::Unknown) => Truth::Unknown,
            _ => Truth::False,
        }
    }
}

/// Evaluate a WHERE predicate against a row.
///
/// A row is selected only when the predicate is definitely true; unknown
/// does not select. See [`Truth`].
fn evaluate(expr: &Expr, table: &TableDef, row: &[Value]) -> Result<bool> {
    Ok(evaluate_truth(expr, table, row)?.is_true())
}

fn evaluate_truth(expr: &Expr, table: &TableDef, row: &[Value]) -> Result<Truth> {
    match expr {
        Expr::BinaryOp { left, op, right } => match op {
            BinaryOperator::And => {
                Ok(evaluate_truth(left, table, row)?.and(evaluate_truth(right, table, row)?))
            }
            BinaryOperator::Or => {
                Ok(evaluate_truth(left, table, row)?.or(evaluate_truth(right, table, row)?))
            }
            _ => {
                let l = resolve(left, table, row)?;
                let r = resolve(right, table, row)?;
                compare(&l, op, &r)
            }
        },
        Expr::Nested(inner) => evaluate_truth(inner, table, row),
        Expr::UnaryOp {
            op: sqlparser::ast::UnaryOperator::Not,
            expr,
        } => Ok(evaluate_truth(expr, table, row)?.not()),
        // IS NULL is always definite, which is why it is the way to test
        // for NULL rather than `= NULL`.
        Expr::IsNull(inner) => Ok(Truth::of(resolve(inner, table, row)?.is_null())),
        Expr::IsNotNull(inner) => Ok(Truth::of(!resolve(inner, table, row)?.is_null())),
        Expr::Value(SqlValue::Boolean(b)) => Ok(Truth::of(*b)),
        other => Err(Error::Sql(format!("unsupported WHERE expression: {other}"))),
    }
}

fn resolve(expr: &Expr, table: &TableDef, row: &[Value]) -> Result<Value> {
    match expr {
        Expr::Identifier(ident) => {
            let i = table.column_index(&ident.value).ok_or_else(|| {
                Error::Sql(format!("no such column: {}.{}", table.name, ident.value))
            })?;
            Ok(row[i].clone())
        }
        Expr::CompoundIdentifier(parts) => {
            let last = parts
                .last()
                .ok_or_else(|| Error::Sql("empty identifier".into()))?;
            let i = table.column_index(&last.value).ok_or_else(|| {
                Error::Sql(format!("no such column: {}.{}", table.name, last.value))
            })?;
            Ok(row[i].clone())
        }
        Expr::Nested(inner) => resolve(inner, table, row),
        other => literal(other),
    }
}

fn compare(left: &Value, op: &BinaryOperator, right: &Value) -> Result<Truth> {
    use std::cmp::Ordering;

    if left.is_null() || right.is_null() {
        // Unknown, not false: the difference is visible under NOT.
        return Ok(Truth::Unknown);
    }

    let ordering = match (left, right) {
        (Value::Integer(a), Value::Integer(b)) => a.partial_cmp(b),
        (Value::Real(a), Value::Real(b)) => a.partial_cmp(b),
        (Value::Integer(a), Value::Real(b)) => (*a as f64).partial_cmp(b),
        (Value::Real(a), Value::Integer(b)) => a.partial_cmp(&(*b as f64)),
        (Value::Text(a), Value::Text(b)) => a.partial_cmp(b),
        (Value::Blob(a), Value::Blob(b)) => a.partial_cmp(b),
        (Value::Boolean(a), Value::Boolean(b)) => a.partial_cmp(b),
        _ => {
            return Err(Error::Sql(format!(
                "cannot compare {left} with {right}: different types"
            )))
        }
    };
    // NaN has no ordering, so comparisons against it are definitely false
    // rather than unknown, matching IEEE semantics.
    let Some(ordering) = ordering else {
        return Ok(Truth::False);
    };

    Ok(Truth::of(match op {
        BinaryOperator::Eq => ordering == Ordering::Equal,
        BinaryOperator::NotEq => ordering != Ordering::Equal,
        BinaryOperator::Lt => ordering == Ordering::Less,
        BinaryOperator::LtEq => ordering != Ordering::Greater,
        BinaryOperator::Gt => ordering == Ordering::Greater,
        BinaryOperator::GtEq => ordering != Ordering::Less,
        other => return Err(Error::Sql(format!("unsupported operator: {other}"))),
    }))
}

// ---- parsing helpers ----

/// Parse a vector literal, written as a bracketed list in a string:
/// `'[0.1, -0.2, 0.3]'`.
///
/// SQL has no array literal syntax that `sqlparser` accepts in a generic
/// dialect, so the text form keeps queries portable and keeps the parser
/// unmodified.
fn parse_vector_literal(text: &str) -> Option<Vector> {
    let inner = text.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut values = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        values.push(part.parse::<f32>().ok()?);
    }
    Vector::new(values).ok()
}

fn literal(expr: &Expr) -> Result<Value> {
    match expr {
        Expr::Value(v) => match v {
            SqlValue::Number(n, _) => {
                if let Ok(i) = n.parse::<i64>() {
                    Ok(Value::Integer(i))
                } else {
                    n.parse::<f64>()
                        .map(Value::Real)
                        .map_err(|_| Error::Sql(format!("bad number: {n}")))
                }
            }
            SqlValue::SingleQuotedString(s) | SqlValue::DoubleQuotedString(s) => {
                Ok(Value::Text(s.clone()))
            }
            SqlValue::Boolean(b) => Ok(Value::Boolean(*b)),
            SqlValue::Null => Ok(Value::Null),
            other => Err(Error::Sql(format!("unsupported literal: {other}"))),
        },
        Expr::UnaryOp {
            op: sqlparser::ast::UnaryOperator::Minus,
            expr,
        } => {
            // i64::MIN has no positive counterpart, so parsing the digits
            // alone overflows i64 and falls through to f64, which rounds:
            // -9223372036854775808 became -9223372036854776000. Parse the
            // negated text instead.
            if let Expr::Value(SqlValue::Number(digits, _)) = expr.as_ref() {
                if let Ok(i) = format!("-{digits}").parse::<i64>() {
                    return Ok(Value::Integer(i));
                }
            }
            match literal(expr)? {
                Value::Integer(i) => Ok(Value::Integer(
                    i.checked_neg()
                        .ok_or_else(|| Error::Sql(format!("cannot negate {i}")))?,
                )),
                Value::Real(f) => Ok(Value::Real(-f)),
                other => Err(Error::Sql(format!("cannot negate {other}"))),
            }
        }
        Expr::Nested(inner) => literal(inner),
        other => Err(Error::Sql(format!("expected a literal, found: {other}"))),
    }
}

fn map_type(ty: &sqlparser::ast::DataType) -> Result<DataType> {
    use sqlparser::ast::DataType as T;

    // VECTOR(n) is not standard SQL, so sqlparser hands it back as a custom
    // type with its argument as a string.
    if let T::Custom(name, args) = ty {
        let name = name.to_string().to_ascii_lowercase();
        if name == "vector" {
            let dimension = args
                .first()
                .and_then(|a| a.parse::<usize>().ok())
                .ok_or_else(|| Error::Sql("VECTOR needs a dimension, as in VECTOR(768)".into()))?;
            if dimension == 0 || dimension > crate::vector::MAX_DIMENSION {
                return Err(Error::Sql(format!(
                    "VECTOR dimension must be between 1 and {}",
                    crate::vector::MAX_DIMENSION
                )));
            }
            return Ok(DataType::Vector(dimension));
        }
    }

    Ok(match ty {
        T::Int(_) | T::Integer(_) | T::BigInt(_) | T::SmallInt(_) | T::TinyInt(_) => {
            DataType::Integer
        }
        T::Real | T::Double | T::Float(_) | T::Decimal(_) | T::Numeric(_) => DataType::Real,
        T::Text | T::Varchar(_) | T::Char(_) | T::String(_) | T::CharVarying(_) => DataType::Text,
        T::Blob(_) | T::Bytea | T::Binary(_) | T::Varbinary(_) => DataType::Blob,
        T::Boolean | T::Bool => DataType::Boolean,
        other => return Err(Error::Sql(format!("unsupported type: {other}"))),
    })
}

fn object_name(name: &sqlparser::ast::ObjectName) -> Result<String> {
    name.0
        .last()
        .map(|i| i.value.clone())
        .ok_or_else(|| Error::Sql("empty object name".into()))
}

fn table_from(factor: &TableFactor) -> Result<String> {
    match factor {
        TableFactor::Table { name, .. } => object_name(name),
        other => Err(Error::Sql(format!("unsupported FROM clause: {other}"))),
    }
}

/// Bytes a value occupies when encoded inline.
fn encode_value_len(value: &Value) -> usize {
    let mut buf = Vec::new();
    value.encode(&mut buf);
    buf.len()
}

fn first_word(s: &str) -> String {
    s.split_whitespace().next().unwrap_or(s).to_string()
}

/// Shorthand for `SELECT`-style access without writing SQL.
impl Sql {
    /// Every row of a table.
    pub fn select_all(&mut self, db: &mut Db, table: &str) -> Result<Vec<Vec<Value>>> {
        let def = self.load_table(db, table)?;
        self.fetch(db, &def, None)
    }
}
