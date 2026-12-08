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
//! # Not implemented
//!
//! JOINs, GROUP BY, aggregates, subqueries, ORDER BY on non-key columns,
//! ALTER TABLE, and transactions spanning statements. Each would be an
//! honest addition; none is pretended at.

use sqlparser::ast::{
    Assignment, AssignmentTarget, BinaryOperator, ColumnOption, Expr, FromTable, Query, SelectItem,
    SetExpr, Statement, TableFactor, Value as SqlValue,
};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;

use crate::btree::BTree;
use crate::catalog::{Column, TableDef, SCHEMA_PREFIX};
use crate::db::Db;
use crate::error::{Error, Result};
use crate::value::{decode_row, encode_row, DataType, Value};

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
        let statements = Parser::parse_sql(&GenericDialect {}, sql)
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
                values[*slot] = literal(expr)?;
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

            self.tree.insert(db, &row_key, &encode_row(&values))?;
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

        // ORDER BY parses into the Query rather than the Select, so a
        // check on the Select alone would let it through and return
        // primary-key order as though it had been applied.
        if q.order_by.is_some() {
            return Err(Error::Sql(
                "ORDER BY is not supported: rows come back in primary key order".into(),
            ));
        }
        if q.offset.is_some() {
            return Err(Error::Sql("OFFSET is not supported".into()));
        }
        if select.distinct.is_some() {
            return Err(Error::Sql("DISTINCT is not supported".into()));
        }

        let name = table_from(&select.from[0].relation)?;
        let table = self.load_table(db, &name)?;
        let mut rows = self.fetch(db, &table, select.selection.as_ref())?;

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
                    rows.push(decode_row(&bytes)?);
                }
            }
            Plan::IndexLookup { column, value } => {
                let index_key = table.index_key(&column, &value)?;
                if let Some(row_key) = self.tree.get(db, &index_key)? {
                    if let Some(bytes) = self.tree.get(db, &row_key)? {
                        rows.push(decode_row(&bytes)?);
                    }
                }
            }
            Plan::Scan => {
                for (_, bytes) in self.tree.prefix(db, &table.row_prefix())? {
                    rows.push(decode_row(&bytes)?);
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

            self.tree.insert(db, &key, &encode_row(&new_row))?;
            count += 1;
        }
        Ok(Outcome::Affected(count))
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
