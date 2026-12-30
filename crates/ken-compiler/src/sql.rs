//! Minimal SQL frontend lowering a supported `SELECT` subset into [`QueryIr`] (`data-query-ir/v1`).
//!
//! Supported clauses:
//! - `SELECT` (`*`, column references, `SUM`/`COUNT`/`AVG`/`MIN`/`MAX`/`MEDIAN` and
//!   unratified statistic names so [`validate_ir`] enforces capability gates, optional `AS alias`)
//! - `FROM` (`table` or `layer.table` where `layer` is `bronze`, `silver`, or `gold`)
//! - `WHERE` (`=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`, `IS [NOT] NULL`,
//!   `[NOT] IN (...)`, `[NOT] LIKE`, `[NOT] ILIKE`, parenthesized expressions)
//! - `GROUP BY` (ordered column references)
//! - `ORDER BY` (column or aggregate alias references, `ASC`/`DESC`, `NULLS FIRST`/`NULLS LAST`)
//! - `LIMIT` (non-negative integer)
//!
//! No history I/O is performed during parsing; callers pass the resulting [`QueryIr`]
//! directly to [`crate::typecheck_query_ir`] or [`crate::admit_query`].

use std::collections::BTreeMap;

use ken_numeric::EXACT_PROFILE_ID;
use thiserror::Error;

use crate::ir::{
    AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
    GroupKey, IrError, Layer, LiteralValue, Measure, NullsOrder, ProjectedField, QueryIr,
    QueryNode, RelationRef, SemanticType, SortDirection, SortKey, validate_ir,
};

/// Errors produced when lexing, parsing, or lowering a SQL query into [`QueryIr`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SqlError {
    /// Input SQL string was empty or whitespace-only.
    #[error("SQL query must not be empty")]
    EmptyInput,
    /// Unexpected character encountered by the lexer.
    #[error("unexpected character {ch:?} at byte offset {offset}")]
    UnexpectedChar {
        /// Offending character.
        ch: char,
        /// Byte offset in the input string.
        offset: usize,
    },
    /// Single-quoted string or double-quoted identifier was not closed.
    #[error("unterminated quoted token starting at byte offset {offset}")]
    UnterminatedString {
        /// Starting byte offset.
        offset: usize,
    },
    /// Numeric literal failed validation or parsing.
    #[error("invalid numeric literal {text:?} at byte offset {offset}")]
    InvalidNumber {
        /// Raw numeric literal text.
        text: String,
        /// Byte offset in the input string.
        offset: usize,
    },
    /// Parser encountered a token other than what the grammar expected.
    #[error("expected {expected}, found {found} at byte offset {offset}")]
    UnexpectedToken {
        /// Description of expected token(s).
        expected: String,
        /// Human-readable description of the actual token.
        found: String,
        /// Byte offset in the input string.
        offset: usize,
    },
    /// Parser reached end of input before completing a clause.
    #[error("unexpected end of SQL input; expected {expected}")]
    UnexpectedEof {
        /// Description of what was expected.
        expected: &'static str,
    },
    /// Unknown layer qualifier in `FROM <layer>.<table>`.
    #[error("invalid layer {found:?}; expected bronze, silver, or gold")]
    InvalidLayer {
        /// Layer name found before the dot.
        found: String,
    },
    /// Aggregate function was invoked with unsupported arguments.
    #[error("invalid arguments for {op}: {detail}")]
    InvalidAggregateArity {
        /// Aggregate operator name.
        op: &'static str,
        /// Reason the arguments were rejected.
        detail: &'static str,
    },
    /// Query used a valid SQL construct outside the supported v1 subset.
    #[error("unsupported SQL feature: {feature}")]
    UnsupportedFeature {
        /// Description of the unsupported construct.
        feature: String,
    },
    /// Named SQL parameter `$name` was referenced without a supplied typed value.
    #[error("unbound SQL parameter ${name} at byte offset {offset}")]
    UnboundParameter {
        /// Missing parameter identifier (without leading `$`).
        name: String,
        /// Byte offset of `$name` in the SQL string.
        offset: usize,
    },
    /// Bound SQL parameter `$name` had an incompatible literal type for its syntactic position.
    #[error("parameter ${name} at byte offset {offset} expects {expected}")]
    InvalidParameterType {
        /// Offending parameter identifier (without leading `$`).
        name: String,
        /// Expected literal kind for the SQL clause.
        expected: &'static str,
        /// Byte offset of `$name` in the SQL string.
        offset: usize,
    },
    /// Lowered IR failed `data-query-ir/v1` validation.
    #[error(transparent)]
    Ir(#[from] IrError),
}

/// Parses a SQL query in the supported subset directly into a validated [`QueryIr`].
///
/// Uses [`EXACT_PROFILE_ID`] (`bunny.exact/v1`) and [`DEFAULT_EXECUTION_PROFILE`]
/// (`ken.exec/v1`). Unqualified relation names default to [`Layer::Silver`].
///
/// # Errors
///
/// Returns [`SqlError`] on lexical, syntax, unsupported-feature, or IR validation errors.
pub fn parse_sql_to_ir(sql: &str) -> Result<QueryIr, SqlError> {
    parse_sql_to_ir_with_profile(sql, EXACT_PROFILE_ID, DEFAULT_EXECUTION_PROFILE)
}

/// Parses a SQL query into a validated [`QueryIr`] with explicit profile identifiers.
///
/// # Errors
///
/// Returns [`SqlError`] on lexical, syntax, unsupported-feature, or IR validation errors.
pub fn parse_sql_to_ir_with_profile(
    sql: &str,
    numeric_profile: &str,
    execution_profile: &str,
) -> Result<QueryIr, SqlError> {
    parse_sql_to_ir_with_params(sql, &BTreeMap::new(), numeric_profile, execution_profile)
}

/// Parses a SQL query with explicit typed named parameters (`$name`) into a validated
/// [`QueryIr`] (`data-query-ir/v1`) with explicit profile identifiers (`Z01`, `EF02`).
///
/// Every `$name` placeholder in `sql` is resolved against `parameters` and lowered into
/// the exact typed [`LiteralValue`] expression while also recording `parameters` in sorted
/// canonical key order on [`QueryIr::parameters`]. Unbound placeholders and invalid
/// parameter types fail closed.
///
/// # Errors
///
/// Returns [`SqlError`] on lexical, syntax, unbound/mismatched parameter, unsupported
/// feature, or IR validation errors.
pub fn parse_sql_to_ir_with_params(
    sql: &str,
    parameters: &BTreeMap<String, LiteralValue>,
    numeric_profile: &str,
    execution_profile: &str,
) -> Result<QueryIr, SqlError> {
    if sql.trim().is_empty() {
        return Err(SqlError::EmptyInput);
    }
    let tokens = tokenize(sql)?;
    let mut parser = Parser::new(&tokens, parameters);
    let root = parser.parse_query()?;
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        root,
        parameters: parameters.clone(),
        numeric_profile: numeric_profile.to_owned(),
        execution_profile: execution_profile.to_owned(),
    };
    validate_ir(&ir)?;
    Ok(ir)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    QuotedIdent(String),
    Param(String),
    StringLit(String),
    IntLit(String),
    FloatLit(String),
    LParen,
    RParen,
    Comma,
    Dot,
    Star,
    Minus,
    Semi,
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
}

impl TokenKind {
    fn describe(&self) -> String {
        match self {
            Self::Ident(s) | Self::QuotedIdent(s) => format!("{s:?}"),
            Self::Param(s) => format!("${s}"),
            Self::StringLit(s) => format!("'{s}'"),
            Self::IntLit(s) | Self::FloatLit(s) => s.clone(),
            Self::LParen => "'('".to_owned(),
            Self::RParen => "')'".to_owned(),
            Self::Comma => "','".to_owned(),
            Self::Dot => "'.'".to_owned(),
            Self::Star => "'*'".to_owned(),
            Self::Minus => "'-'".to_owned(),
            Self::Semi => "';'".to_owned(),
            Self::Eq => "'='".to_owned(),
            Self::Ne => "'!='".to_owned(),
            Self::Lt => "'<'".to_owned(),
            Self::Lte => "'<='".to_owned(),
            Self::Gt => "'>'".to_owned(),
            Self::Gte => "'>='".to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    offset: usize,
}

fn tokenize(input: &str) -> Result<Vec<Token>, SqlError> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if b.is_ascii_whitespace() {
            pos = pos.saturating_add(1);
            continue;
        }
        if b == b'-' && bytes.get(pos.saturating_add(1)) == Some(&b'-') {
            while pos < bytes.len() && bytes.get(pos) != Some(&b'\n') {
                pos = pos.saturating_add(1);
            }
            continue;
        }
        let (kind, next) = read_next_token(input, bytes, pos, b)?;
        tokens.push(Token { kind, offset: pos });
        pos = next;
    }

    Ok(tokens)
}

fn read_next_token(
    input: &str,
    bytes: &[u8],
    pos: usize,
    b: u8,
) -> Result<(TokenKind, usize), SqlError> {
    let one = pos.saturating_add(1);
    let two = pos.saturating_add(2);
    match b {
        b'(' => Ok((TokenKind::LParen, one)),
        b')' => Ok((TokenKind::RParen, one)),
        b',' => Ok((TokenKind::Comma, one)),
        b'.' => Ok((TokenKind::Dot, one)),
        b'*' => Ok((TokenKind::Star, one)),
        b'-' => Ok((TokenKind::Minus, one)),
        b';' => Ok((TokenKind::Semi, one)),
        b'=' => Ok((TokenKind::Eq, one)),
        b'!' if bytes.get(one) == Some(&b'=') => Ok((TokenKind::Ne, two)),
        b'<' => match bytes.get(one) {
            Some(b'=') => Ok((TokenKind::Lte, two)),
            Some(b'>') => Ok((TokenKind::Ne, two)),
            _ => Ok((TokenKind::Lt, one)),
        },
        b'>' => {
            if bytes.get(one) == Some(&b'=') {
                Ok((TokenKind::Gte, two))
            } else {
                Ok((TokenKind::Gt, one))
            }
        }
        b'\'' => {
            let (s, next) = read_quoted(input, pos, b'\'')?;
            Ok((TokenKind::StringLit(s), next))
        }
        b'"' => {
            let (s, next) = read_quoted(input, pos, b'"')?;
            Ok((TokenKind::QuotedIdent(s), next))
        }
        b'0'..=b'9' => read_number(input, pos),
        b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
            let (s, next) = read_ident(input, pos);
            Ok((TokenKind::Ident(s), next))
        }
        b'$' if matches!(bytes.get(one), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_')) => {
            let (s, next) = read_ident(input, one);
            Ok((TokenKind::Param(s), next))
        }
        _ => {
            let ch = input[pos..].chars().next().unwrap_or('?');
            Err(SqlError::UnexpectedChar { ch, offset: pos })
        }
    }
}

fn read_quoted(input: &str, start: usize, quote: u8) -> Result<(String, usize), SqlError> {
    let bytes = input.as_bytes();
    let mut pos = start.saturating_add(1);
    let mut out = String::new();
    while pos < bytes.len() {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if b == quote {
            if bytes.get(pos.saturating_add(1)) == Some(&quote) {
                out.push(char::from(quote));
                pos = pos.saturating_add(2);
                continue;
            }
            return Ok((out, pos.saturating_add(1)));
        }
        let Some(ch) = input[pos..].chars().next() else {
            break;
        };
        out.push(ch);
        pos = pos.saturating_add(ch.len_utf8());
    }
    Err(SqlError::UnterminatedString { offset: start })
}

fn read_number(input: &str, start: usize) -> Result<(TokenKind, usize), SqlError> {
    let bytes = input.as_bytes();
    let mut pos = start;
    while matches!(bytes.get(pos), Some(b'0'..=b'9')) {
        pos = pos.saturating_add(1);
    }
    let is_float = bytes.get(pos) == Some(&b'.');
    if is_float {
        pos = pos.saturating_add(1);
        let frac_start = pos;
        while matches!(bytes.get(pos), Some(b'0'..=b'9')) {
            pos = pos.saturating_add(1);
        }
        if pos == frac_start {
            return Err(SqlError::InvalidNumber {
                text: input[start..pos].to_owned(),
                offset: start,
            });
        }
    }
    let text = input[start..pos].to_owned();
    let kind = if is_float {
        TokenKind::FloatLit(text)
    } else {
        TokenKind::IntLit(text)
    };
    Ok((kind, pos))
}

fn read_ident(input: &str, start: usize) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut pos = start;
    while matches!(
        bytes.get(pos),
        Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')
    ) {
        pos = pos.saturating_add(1);
    }
    (input[start..pos].to_owned(), pos)
}

enum SelectItem {
    Wildcard,
    Column {
        field_id: String,
        alias: String,
        has_explicit_alias: bool,
    },
    Aggregate {
        op: AggregateOp,
        arg: Option<String>,
        alias: String,
    },
}

struct Parser<'a> {
    tokens: &'a [Token],
    parameters: &'a BTreeMap<String, LiteralValue>,
    pos: usize,
}

impl<'a> Parser<'a> {
    const fn new(tokens: &'a [Token], parameters: &'a BTreeMap<String, LiteralValue>) -> Self {
        Self {
            tokens,
            parameters,
            pos: 0,
        }
    }

    fn resolve_param(&self, name: &str, offset: usize) -> Result<&'a LiteralValue, SqlError> {
        self.parameters
            .get(name)
            .ok_or_else(|| SqlError::UnboundParameter {
                name: name.to_owned(),
                offset,
            })
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos = self.pos.saturating_add(1);
        Some(tok)
    }

    fn is_keyword(&self, kw: &str) -> bool {
        matches!(
            self.peek().map(|t| &t.kind),
            Some(TokenKind::Ident(s)) if s.eq_ignore_ascii_case(kw)
        )
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        if self.is_keyword(kw) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn expect_keyword(&mut self, kw: &'static str) -> Result<(), SqlError> {
        let Some(tok) = self.peek() else {
            return Err(SqlError::UnexpectedEof { expected: kw });
        };
        if matches!(&tok.kind, TokenKind::Ident(s) if s.eq_ignore_ascii_case(kw)) {
            self.pos = self.pos.saturating_add(1);
            Ok(())
        } else {
            Err(SqlError::UnexpectedToken {
                expected: kw.to_owned(),
                found: tok.kind.describe(),
                offset: tok.offset,
            })
        }
    }

    fn eat_kind(&mut self, expected: &TokenKind) -> bool {
        if self.peek().is_some_and(|t| &t.kind == expected) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn expect_kind(&mut self, expected: &TokenKind, label: &'static str) -> Result<(), SqlError> {
        let Some(tok) = self.peek() else {
            return Err(SqlError::UnexpectedEof { expected: label });
        };
        if &tok.kind == expected {
            self.pos = self.pos.saturating_add(1);
            Ok(())
        } else {
            Err(SqlError::UnexpectedToken {
                expected: label.to_owned(),
                found: tok.kind.describe(),
                offset: tok.offset,
            })
        }
    }

    fn expect_ident(&mut self, expected: &'static str) -> Result<String, SqlError> {
        let Some(tok) = self.advance() else {
            return Err(SqlError::UnexpectedEof { expected });
        };
        match &tok.kind {
            TokenKind::Ident(s) | TokenKind::QuotedIdent(s) => Ok(s.clone()),
            other => Err(SqlError::UnexpectedToken {
                expected: expected.to_owned(),
                found: other.describe(),
                offset: tok.offset,
            }),
        }
    }

    fn parse_query(&mut self) -> Result<QueryNode, SqlError> {
        self.expect_keyword("SELECT")?;
        let select_items = self.parse_select_list()?;

        self.expect_keyword("FROM")?;
        let relation = self.parse_relation_ref()?;

        let mut node = QueryNode::Scan { relation };

        if self.eat_keyword("WHERE") {
            let predicate = self.parse_expr()?;
            node = QueryNode::Filter {
                input: Box::new(node),
                predicate,
            };
        }

        let group_cols = if self.eat_keyword("GROUP") {
            self.expect_keyword("BY")?;
            self.parse_ident_list()?
        } else {
            Vec::new()
        };

        let mut agg_aliases = BTreeMap::new();
        node = build_group_and_project(node, &select_items, &group_cols, &mut agg_aliases)?;

        if self.eat_keyword("ORDER") {
            self.expect_keyword("BY")?;
            let keys = self.parse_order_by(&agg_aliases)?;
            node = QueryNode::Sort {
                input: Box::new(node),
                keys,
            };
        }

        if self.eat_keyword("LIMIT") {
            let count = self.parse_limit()?;
            node = QueryNode::Limit {
                input: Box::new(node),
                count,
            };
        }

        let _ = self.eat_kind(&TokenKind::Semi);

        if let Some(tok) = self.peek() {
            return Err(SqlError::UnexpectedToken {
                expected: "end of query".to_owned(),
                found: tok.kind.describe(),
                offset: tok.offset,
            });
        }

        Ok(node)
    }

    fn parse_select_list(&mut self) -> Result<Vec<SelectItem>, SqlError> {
        let mut items = Vec::new();
        loop {
            items.push(self.parse_select_item()?);
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(items)
    }

    fn parse_select_item(&mut self) -> Result<SelectItem, SqlError> {
        if self.eat_kind(&TokenKind::Star) {
            return Ok(SelectItem::Wildcard);
        }

        let name = self.expect_ident("column name or aggregate")?;
        if self.eat_kind(&TokenKind::LParen) {
            let op = parse_aggregate_op(&name)?;
            let arg = if self.eat_kind(&TokenKind::Star) {
                if op != AggregateOp::Count {
                    return Err(SqlError::InvalidAggregateArity {
                        op: aggregate_op_label(op),
                        detail: "wildcard '*' is only supported for COUNT(*)",
                    });
                }
                None
            } else {
                let col = self.expect_ident("argument column name")?;
                Some(col)
            };
            self.expect_kind(&TokenKind::RParen, "')'")?;
            let default_alias = default_agg_alias(op, arg.as_deref());
            let alias = self.parse_optional_alias()?.unwrap_or(default_alias);
            return Ok(SelectItem::Aggregate { op, arg, alias });
        }

        let explicit_alias = self.parse_optional_alias()?;
        let has_explicit_alias = explicit_alias.is_some();
        let alias = explicit_alias.unwrap_or_else(|| name.clone());
        Ok(SelectItem::Column {
            field_id: name,
            alias,
            has_explicit_alias,
        })
    }

    fn parse_optional_alias(&mut self) -> Result<Option<String>, SqlError> {
        if self.eat_keyword("AS") {
            return Ok(Some(self.expect_ident("alias")?));
        }
        if let Some(tok) = self.peek()
            && let TokenKind::Ident(s) = &tok.kind
            && !is_clause_keyword(s)
        {
            self.pos = self.pos.saturating_add(1);
            return Ok(Some(s.clone()));
        }
        Ok(None)
    }

    fn parse_relation_ref(&mut self) -> Result<RelationRef, SqlError> {
        let first = self.expect_ident("table name")?;
        if self.eat_kind(&TokenKind::Dot) {
            let layer = match first.to_ascii_lowercase().as_str() {
                "bronze" => Layer::Bronze,
                "silver" => Layer::Silver,
                "gold" => Layer::Gold,
                _ => return Err(SqlError::InvalidLayer { found: first }),
            };
            let name = self.expect_ident("table name after layer")?;
            Ok(RelationRef {
                layer,
                name,
                schema_digest: None,
            })
        } else {
            Ok(RelationRef {
                layer: Layer::Silver,
                name: first,
                schema_digest: None,
            })
        }
    }

    fn parse_ident_list(&mut self) -> Result<Vec<String>, SqlError> {
        let mut items = Vec::new();
        loop {
            items.push(self.expect_ident("column name")?);
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(items)
    }

    fn parse_order_by(
        &mut self,
        agg_aliases: &BTreeMap<String, (AggregateOp, SemanticType)>,
    ) -> Result<Vec<SortKey>, SqlError> {
        let mut keys = Vec::new();
        loop {
            let col = self.expect_ident("sort column or alias")?;
            let expr = if let Some(&(agg, semantic_type)) = agg_aliases.get(&col) {
                Expr::AggregateRef {
                    alias: col,
                    agg,
                    semantic_type,
                }
            } else {
                Expr::Field {
                    field_id: col,
                    semantic_type: SemanticType::String,
                }
            };
            let direction = if self.eat_keyword("DESC") {
                SortDirection::Desc
            } else {
                let _ = self.eat_keyword("ASC");
                SortDirection::Asc
            };
            let nulls = if self.eat_keyword("NULLS") {
                if self.eat_keyword("FIRST") {
                    NullsOrder::First
                } else if self.eat_keyword("LAST") {
                    NullsOrder::Last
                } else {
                    return Err(SqlError::UnexpectedEof {
                        expected: "FIRST or LAST after NULLS",
                    });
                }
            } else {
                match direction {
                    SortDirection::Asc => NullsOrder::Last,
                    SortDirection::Desc => NullsOrder::First,
                }
            };
            keys.push(SortKey {
                expr,
                direction,
                nulls,
            });
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(keys)
    }

    fn parse_limit(&mut self) -> Result<u64, SqlError> {
        let Some(tok) = self.advance() else {
            return Err(SqlError::UnexpectedEof {
                expected: "non-negative integer for LIMIT",
            });
        };
        match &tok.kind {
            TokenKind::IntLit(s) => s.parse::<u64>().map_err(|_| SqlError::InvalidNumber {
                text: s.clone(),
                offset: tok.offset,
            }),
            TokenKind::Param(name) => {
                let lit = self.resolve_param(name, tok.offset)?;
                match lit {
                    LiteralValue::ExactInt(s) => {
                        s.parse::<u64>()
                            .map_err(|_| SqlError::InvalidParameterType {
                                name: name.clone(),
                                expected: "non-negative integer for LIMIT",
                                offset: tok.offset,
                            })
                    }
                    _ => Err(SqlError::InvalidParameterType {
                        name: name.clone(),
                        expected: "non-negative integer for LIMIT",
                        offset: tok.offset,
                    }),
                }
            }
            other => Err(SqlError::UnexpectedToken {
                expected: "non-negative integer for LIMIT".to_owned(),
                found: other.describe(),
                offset: tok.offset,
            }),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, SqlError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, SqlError> {
        let mut args = vec![self.parse_and()?];
        while self.eat_keyword("OR") {
            args.push(self.parse_and()?);
        }
        if args.len() == 1 {
            return args.pop().ok_or(SqlError::UnexpectedEof {
                expected: "expression",
            });
        }
        Ok(Expr::Boolean {
            bool_op: BooleanOp::Or,
            args,
        })
    }

    fn parse_and(&mut self) -> Result<Expr, SqlError> {
        let mut args = vec![self.parse_not()?];
        while self.eat_keyword("AND") {
            args.push(self.parse_not()?);
        }
        if args.len() == 1 {
            return args.pop().ok_or(SqlError::UnexpectedEof {
                expected: "expression",
            });
        }
        Ok(Expr::Boolean {
            bool_op: BooleanOp::And,
            args,
        })
    }

    fn parse_not(&mut self) -> Result<Expr, SqlError> {
        if self.eat_keyword("NOT") {
            let inner = self.parse_not()?;
            return Ok(Expr::Boolean {
                bool_op: BooleanOp::Not,
                args: vec![inner],
            });
        }
        self.parse_predicate()
    }

    fn parse_predicate(&mut self) -> Result<Expr, SqlError> {
        let left = self.parse_primary()?;

        if self.eat_keyword("IS") {
            let negated = self.eat_keyword("NOT");
            self.expect_keyword("NULL")?;
            return Ok(Expr::IsNull {
                input: Box::new(left),
                negated,
            });
        }

        let negated = self.eat_keyword("NOT");
        if self.eat_keyword("IN") {
            self.expect_kind(&TokenKind::LParen, "'('")?;
            let mut values = Vec::new();
            loop {
                values.push(self.parse_primary()?);
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RParen, "')'")?;
            return Ok(Expr::In {
                input: Box::new(left),
                values,
                negated,
            });
        }

        if self.eat_keyword("LIKE") || self.is_keyword("ILIKE") {
            let case_insensitive = self.eat_keyword("ILIKE");
            let pattern = self.expect_string_lit("pattern literal")?;
            return Ok(Expr::Like {
                input: Box::new(left),
                pattern,
                case_insensitive,
                negated,
            });
        }

        if negated {
            return Err(SqlError::UnsupportedFeature {
                feature: "NOT without IN, LIKE, or ILIKE in predicate position".to_owned(),
            });
        }

        let cmp = match self.peek().map(|t| &t.kind) {
            Some(TokenKind::Eq) => Some(CompareOp::Eq),
            Some(TokenKind::Ne) => Some(CompareOp::Ne),
            Some(TokenKind::Lt) => Some(CompareOp::Lt),
            Some(TokenKind::Lte) => Some(CompareOp::Lte),
            Some(TokenKind::Gt) => Some(CompareOp::Gt),
            Some(TokenKind::Gte) => Some(CompareOp::Gte),
            _ => None,
        };
        if let Some(op) = cmp {
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_primary()?;
            return Ok(Expr::Compare {
                cmp: op,
                left: Box::new(left),
                right: Box::new(right),
            });
        }

        Ok(left)
    }

    fn expect_string_lit(&mut self, expected: &'static str) -> Result<String, SqlError> {
        let Some(tok) = self.advance() else {
            return Err(SqlError::UnexpectedEof { expected });
        };
        match &tok.kind {
            TokenKind::StringLit(s) => Ok(s.clone()),
            TokenKind::Param(name) => {
                let lit = self.resolve_param(name, tok.offset)?;
                match lit {
                    LiteralValue::String(s) => Ok(s.clone()),
                    _ => Err(SqlError::InvalidParameterType {
                        name: name.clone(),
                        expected,
                        offset: tok.offset,
                    }),
                }
            }
            other => Err(SqlError::UnexpectedToken {
                expected: expected.to_owned(),
                found: other.describe(),
                offset: tok.offset,
            }),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, SqlError> {
        let Some(tok) = self.peek().cloned() else {
            return Err(SqlError::UnexpectedEof {
                expected: "expression",
            });
        };

        if self.eat_kind(&TokenKind::LParen) {
            let expr = self.parse_expr()?;
            self.expect_kind(&TokenKind::RParen, "')'")?;
            return Ok(expr);
        }

        if self.eat_kind(&TokenKind::Minus) {
            return self.parse_signed_number(tok.offset);
        }

        self.pos = self.pos.saturating_add(1);
        match tok.kind {
            TokenKind::Param(name) => {
                let lit = self.resolve_param(&name, tok.offset)?;
                Ok(Expr::Literal { value: lit.clone() })
            }
            TokenKind::StringLit(s) => Ok(Expr::Literal {
                value: LiteralValue::String(s),
            }),
            TokenKind::IntLit(s) => Ok(Expr::Literal {
                value: LiteralValue::ExactInt(canonicalize_int(&s, false)),
            }),
            TokenKind::FloatLit(s) => parse_float_expr(&s, false, tok.offset),
            TokenKind::QuotedIdent(id) => Ok(Expr::Field {
                field_id: id,
                semantic_type: SemanticType::String,
            }),
            TokenKind::Ident(s) => {
                if s.eq_ignore_ascii_case("NULL") {
                    Ok(Expr::Literal {
                        value: LiteralValue::Null,
                    })
                } else if s.eq_ignore_ascii_case("TRUE") {
                    Ok(Expr::Literal {
                        value: LiteralValue::Bool(true),
                    })
                } else if s.eq_ignore_ascii_case("FALSE") {
                    Ok(Expr::Literal {
                        value: LiteralValue::Bool(false),
                    })
                } else {
                    Ok(Expr::Field {
                        field_id: s,
                        semantic_type: SemanticType::String,
                    })
                }
            }
            other => Err(SqlError::UnexpectedToken {
                expected: "literal, column name, or '('".to_owned(),
                found: other.describe(),
                offset: tok.offset,
            }),
        }
    }

    fn parse_signed_number(&mut self, minus_offset: usize) -> Result<Expr, SqlError> {
        let Some(tok) = self.advance() else {
            return Err(SqlError::UnexpectedEof {
                expected: "numeric literal after '-'",
            });
        };
        match &tok.kind {
            TokenKind::IntLit(s) => Ok(Expr::Literal {
                value: LiteralValue::ExactInt(canonicalize_int(s, true)),
            }),
            TokenKind::FloatLit(s) => parse_float_expr(s, true, minus_offset),
            other => Err(SqlError::UnexpectedToken {
                expected: "numeric literal after '-'".to_owned(),
                found: other.describe(),
                offset: tok.offset,
            }),
        }
    }
}

fn canonicalize_int(raw: &str, negative: bool) -> String {
    let trimmed = raw.trim_start_matches('0');
    if trimmed.is_empty() {
        return "0".to_owned();
    }
    if negative {
        format!("-{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

fn parse_float_expr(raw: &str, negative: bool, offset: usize) -> Result<Expr, SqlError> {
    let text = if negative {
        format!("-{raw}")
    } else {
        raw.to_owned()
    };
    let val = text.parse::<f64>().map_err(|_| SqlError::InvalidNumber {
        text: text.clone(),
        offset,
    })?;
    if !val.is_finite() {
        return Err(SqlError::InvalidNumber { text, offset });
    }
    let normalized = if val == 0.0 { 0.0 } else { val };
    Ok(Expr::Literal {
        value: LiteralValue::Binary64Finite(normalized),
    })
}

fn parse_aggregate_op(name: &str) -> Result<AggregateOp, SqlError> {
    match name.to_ascii_uppercase().as_str() {
        "SUM" => Ok(AggregateOp::Sum),
        "COUNT" => Ok(AggregateOp::Count),
        "AVG" => Ok(AggregateOp::Avg),
        "MIN" => Ok(AggregateOp::Min),
        "MAX" => Ok(AggregateOp::Max),
        "MEDIAN" => Ok(AggregateOp::Median),
        "CORRELATION" => Ok(AggregateOp::Correlation),
        "REGRESSION" => Ok(AggregateOp::Regression),
        "NNLS" => Ok(AggregateOp::Nnls),
        "QUANTILE" => Ok(AggregateOp::Quantile),
        "SKETCH" => Ok(AggregateOp::Sketch),
        _ => Err(SqlError::UnsupportedFeature {
            feature: format!("function call {name}(...)"),
        }),
    }
}

const fn aggregate_op_label(op: AggregateOp) -> &'static str {
    match op {
        AggregateOp::Sum => "SUM",
        AggregateOp::Count => "COUNT",
        AggregateOp::Avg => "AVG",
        AggregateOp::Min => "MIN",
        AggregateOp::Max => "MAX",
        AggregateOp::Median => "MEDIAN",
        AggregateOp::Correlation => "CORRELATION",
        AggregateOp::Regression => "REGRESSION",
        AggregateOp::Nnls => "NNLS",
        AggregateOp::Quantile => "QUANTILE",
        AggregateOp::Sketch => "SKETCH",
    }
}

const fn aggregate_semantic_type(op: AggregateOp) -> SemanticType {
    match op {
        AggregateOp::Avg | AggregateOp::Median => SemanticType::ExactRational,
        _ => SemanticType::ExactInt,
    }
}

fn default_agg_alias(op: AggregateOp, arg: Option<&str>) -> String {
    let prefix = aggregate_op_label(op).to_ascii_lowercase();
    match arg {
        Some(col) => format!("{prefix}_{col}"),
        None => format!("{prefix}_all"),
    }
}

fn is_clause_keyword(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "FROM" | "WHERE" | "GROUP" | "ORDER" | "LIMIT" | "HAVING" | "UNION" | "JOIN"
    )
}

fn build_simple_project(
    input: QueryNode,
    select_items: &[SelectItem],
) -> Result<QueryNode, SqlError> {
    if select_items.len() == 1 && matches!(select_items.first(), Some(SelectItem::Wildcard)) {
        return Ok(input);
    }
    let mut fields = Vec::with_capacity(select_items.len());
    for item in select_items {
        match item {
            SelectItem::Column {
                field_id, alias, ..
            } => fields.push(ProjectedField {
                alias: alias.clone(),
                expr: Expr::Field {
                    field_id: field_id.clone(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            }),
            SelectItem::Wildcard => {
                return Err(SqlError::UnsupportedFeature {
                    feature: "mixing '*' with explicit columns in SELECT".to_owned(),
                });
            }
            SelectItem::Aggregate { .. } => {
                return Err(SqlError::UnsupportedFeature {
                    feature: "unexpected aggregate without grouping stage".to_owned(),
                });
            }
        }
    }
    Ok(QueryNode::Project {
        input: Box::new(input),
        fields,
    })
}

fn build_group_and_project(
    input: QueryNode,
    select_items: &[SelectItem],
    group_cols: &[String],
    agg_aliases: &mut BTreeMap<String, (AggregateOp, SemanticType)>,
) -> Result<QueryNode, SqlError> {
    let has_agg = select_items
        .iter()
        .any(|item| matches!(item, SelectItem::Aggregate { .. }));
    if group_cols.is_empty() && !has_agg {
        return build_simple_project(input, select_items);
    }

    let keys: Vec<GroupKey> = group_cols
        .iter()
        .map(|col| GroupKey {
            alias: col.clone(),
            expr: Expr::Field {
                field_id: col.clone(),
                semantic_type: SemanticType::String,
            },
        })
        .collect();

    let mut measures = Vec::new();
    let mut projected = Vec::new();
    let mut needs_project = false;
    let has_wildcard = select_items
        .iter()
        .any(|item| matches!(item, SelectItem::Wildcard));

    for item in select_items {
        match item {
            SelectItem::Wildcard => {
                needs_project = false;
            }
            SelectItem::Column {
                field_id,
                alias,
                has_explicit_alias,
            } => {
                if !group_cols.iter().any(|g| g == field_id) {
                    return Err(SqlError::UnsupportedFeature {
                        feature: format!(
                            "selected column {field_id:?} is not in GROUP BY or an aggregate"
                        ),
                    });
                }
                if *has_explicit_alias && alias != field_id {
                    needs_project = true;
                }
                projected.push(ProjectedField {
                    alias: alias.clone(),
                    expr: Expr::Field {
                        field_id: field_id.clone(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                });
            }
            SelectItem::Aggregate { op, arg, alias } => {
                let semantic_type = aggregate_semantic_type(*op);
                let expr = arg.as_ref().map(|col| Expr::Field {
                    field_id: col.clone(),
                    semantic_type: SemanticType::ExactInt,
                });
                measures.push(Measure {
                    alias: alias.clone(),
                    op: *op,
                    expr,
                    semantic_type,
                });
                agg_aliases.insert(alias.clone(), (*op, semantic_type));
                projected.push(ProjectedField {
                    alias: alias.clone(),
                    expr: Expr::AggregateRef {
                        alias: alias.clone(),
                        agg: *op,
                        semantic_type,
                    },
                    semantic_type,
                });
            }
        }
    }

    let grouped = QueryNode::Group {
        input: Box::new(input),
        keys,
        measures,
    };

    if needs_project && !has_wildcard {
        Ok(QueryNode::Project {
            input: Box::new(grouped),
            fields: projected,
        })
    } else {
        Ok(grouped)
    }
}
