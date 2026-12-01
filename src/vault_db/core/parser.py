"""
SQL Query Parser and Inspector Module
Extracts verbs, affected target tables, and sensitive field accesses.
Handles comments (single line, block comments, dollar quotes, strings), CTEs, and comma joins.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple


SQL_RESERVED_KEYWORDS = {
    "select", "from", "where", "join", "into", "table", "update", "set",
    "values", "delete", "insert", "and", "or", "order", "by", "group", "having",
    "limit", "offset", "as", "on", "inner", "left", "right", "outer", "cross",
    "create", "drop", "alter", "truncate", "primary", "foreign", "key"
}

SENSITIVE_FIELD_NAMES = {
    "ssn", "password", "password_hash", "pwd", "secret", "api_key", "token", "auth_token",
    "credit_card", "creditcard", "card_number", "cvv", "pan"
}


@dataclass
class QueryAnalysis:
    raw_query: str
    action: str
    tables: List[str] = field(default_factory=list)
    is_sensitive: bool = False
    sensitive_fields_found: List[str] = field(default_factory=list)
    is_ddl: bool = False


class SQLParser:
    """Parses and analyzes SQL statements for middleware policy checking and auditing."""

    @classmethod
    def tokenize(cls, sql: str) -> List[Tuple[str, str]]:
        """
        State-machine SQL lexical tokenizer.
        Emits (token_type, value) pairs while stripping SQL comments and keeping
        string/dollar literals separate from SQL identifiers and keywords so literals
        like 'FROM users' are never misinterpreted as SQL syntax or table references.
        """
        tokens: List[Tuple[str, str]] = []
        i = 0
        n = len(sql)

        while i < n:
            ch = sql[i]

            if ch.isspace():
                i += 1
                continue

            if ch == '-' and i + 1 < n and sql[i + 1] == '-':
                end = sql.find('\n', i + 2)
                i = n if end == -1 else end + 1
                continue

            if ch == '/' and i + 1 < n and sql[i + 1] == '*':
                end = sql.find('*/', i + 2)
                i = n if end == -1 else end + 2
                continue

            if ch == '$':
                m = re.match(r'^\$[a-zA-Z0-9_]*\$', sql[i:])
                if m:
                    tag = m.group(0)
                    close_pos = sql.find(tag, i + len(tag))
                    if close_pos != -1:
                        tokens.append(("STRING", sql[i:close_pos + len(tag)]))
                        i = close_pos + len(tag)
                    else:
                        tokens.append(("STRING", sql[i:]))
                        i = n
                    continue

            if ch == "'":
                start = i
                i += 1
                while i < n:
                    if sql[i] == "'":
                        if i + 1 < n and sql[i + 1] == "'":
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                tokens.append(("STRING", sql[start:i]))
                continue

            if ch in ('"', '`'):
                quote = ch
                start = i
                i += 1
                while i < n:
                    if sql[i] == quote:
                        if i + 1 < n and sql[i + 1] == quote:
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                tokens.append(("IDENT", sql[start:i]))
                continue

            if ch.isdigit():
                start = i
                while i < n and (sql[i].isdigit() or sql[i] == '.'):
                    i += 1
                tokens.append(("NUMBER", sql[start:i]))
                continue

            if ch.isalpha() or ch == '_':
                start = i
                while i < n and (sql[i].isalnum() or sql[i] == '_'):
                    i += 1
                tokens.append(("WORD", sql[start:i]))
                continue

            if ch in ('(', ')', ',', ';', '.'):
                tokens.append(("PUNCT", ch))
            else:
                tokens.append(("OP", ch))
            i += 1

        return tokens

    @staticmethod
    def strip_comments(sql: str) -> str:
        """
        Strips SQL comments while strictly preserving string literals,
        double-quoted identifiers, PostgreSQL dollar-quoted strings ($tag$...$tag$),
        and correctly stripping block comments (/* ... */) and line comments (--).
        """
        result = []
        i = 0
        n = len(sql)
        in_single = False
        in_double = False
        in_dollar = None

        while i < n:
            # Handle PostgreSQL dollar-quoted strings: $tag$...$tag$ or $$...$$
            if not in_single and not in_double and sql[i] == '$':
                if in_dollar is not None:
                    if sql.startswith(in_dollar, i):
                        result.append(in_dollar)
                        i += len(in_dollar)
                        in_dollar = None
                        continue
                else:
                    m = re.match(r'^\$[a-zA-Z0-9_]*\$', sql[i:])
                    if m:
                        tag = m.group(0)
                        in_dollar = tag
                        result.append(tag)
                        i += len(tag)
                        continue

            if in_dollar is not None:
                result.append(sql[i])
                i += 1
                continue

            # Handle single quotes
            if sql[i] == "'" and not in_double:
                if in_single:
                    if i + 1 < n and sql[i + 1] == "'":
                        result.append("''")
                        i += 2
                        continue
                    in_single = False
                else:
                    in_single = True
                result.append(sql[i])
                i += 1
                continue

            # Handle double quotes
            if sql[i] == '"' and not in_single:
                if in_double:
                    if i + 1 < n and sql[i + 1] == '"':
                        result.append('""')
                        i += 2
                        continue
                    in_double = False
                else:
                    in_double = True
                result.append(sql[i])
                i += 1
                continue

            # Handle comments outside of quotes
            if not in_single and not in_double:
                # Block comments /* ... */
                if sql[i:i + 2] == '/*':
                    end = sql.find('*/', i + 2)
                    if end != -1:
                        i = end + 2
                        result.append(' ')
                        continue
                    else:
                        break
                # Line comments -- ...
                if sql[i:i + 2] == '--':
                    end = sql.find('\n', i + 2)
                    if end != -1:
                        i = end + 1
                        result.append('\n')
                        continue
                    else:
                        break

            result.append(sql[i])
            i += 1

        return ''.join(result)

    @classmethod
    def split_statements(cls, sql: str) -> List[str]:
        """Splits SQL string into statements by semicolons outside of quotes and dollar-quotes."""
        statements = []
        current = []
        in_single = False
        in_double = False
        in_dollar = None
        i = 0
        n = len(sql)

        while i < n:
            char = sql[i]
            if not in_single and not in_double and char == '$':
                if in_dollar is not None:
                    if sql.startswith(in_dollar, i):
                        current.append(in_dollar)
                        i += len(in_dollar)
                        in_dollar = None
                        continue
                else:
                    m = re.match(r'^\$[a-zA-Z0-9_]*\$', sql[i:])
                    if m:
                        tag = m.group(0)
                        in_dollar = tag
                        current.append(tag)
                        i += len(tag)
                        continue

            if in_dollar is not None:
                current.append(char)
                i += 1
                continue

            if char == "'" and not in_double:
                in_single = not in_single
            elif char == '"' and not in_single:
                in_double = not in_double
            elif char == ';' and not in_single and not in_double:
                stmt = ''.join(current).strip()
                if stmt:
                    statements.append(stmt)
                current = []
                i += 1
                continue

            current.append(char)
            i += 1

        last = ''.join(current).strip()
        if last:
            statements.append(last)
        return statements

    @classmethod
    def extract_action(cls, query: str) -> str:
        q = cls.strip_comments(query).strip()

        statements = cls.split_statements(q)
        if len(statements) > 1:
            return "MULTI_STATEMENT"

        tokens = cls.tokenize(q)
        if not tokens:
            return "UNKNOWN"

        word_tokens = [val.upper() for ttype, val in tokens if ttype == "WORD"]
        if not word_tokens:
            return "UNKNOWN"

        first_word = word_tokens[0]
        ddl_verbs = ("DROP", "TRUNCATE", "ALTER", "CREATE", "GRANT", "REVOKE")
        dml_verbs = ("SELECT", "INSERT", "UPDATE", "DELETE")

        # Handle CTEs: WITH ... [DELETE|INSERT|UPDATE] ...
        if first_word == "WITH":
            for verb in ("DELETE", "INSERT", "UPDATE"):
                if verb in word_tokens[1:]:
                    return verb
            return "SELECT"

        if first_word in ddl_verbs:
            return f"DDL:{first_word}"

        if first_word in dml_verbs:
            return first_word

        # Fallback scan of non-literal keyword tokens (ignores words inside strings)
        for verb in ddl_verbs:
            if verb in word_tokens:
                return f"DDL:{verb}"
        for verb in dml_verbs:
            if verb in word_tokens:
                return verb

        return "UNKNOWN"

    @classmethod
    def extract_tables(cls, query: str) -> List[str]:
        """Extracts target relation names from parsed SQL token stream (ignoring string literals)."""
        tables: Set[str] = set()
        tokens = cls.tokenize(query)
        n = len(tokens)

        def read_relation_name(idx: int) -> Tuple[Optional[str], int]:
            """Reads optional schema.table starting at idx, returning (table_name, next_idx)."""
            if idx >= n:
                return None, idx
            ttype, val = tokens[idx]
            if ttype not in ("WORD", "IDENT"):
                return None, idx
            parts = [val.strip('`"\'').lower()]
            cur = idx + 1
            while cur + 1 < n and tokens[cur] == ("PUNCT", ".") and tokens[cur + 1][0] in ("WORD", "IDENT"):
                parts.append(tokens[cur + 1][1].strip('`"\'').lower())
                cur += 2
            name = parts[-1]
            if name and name not in SQL_RESERVED_KEYWORDS:
                return name, cur
            return None, cur

        i = 0
        while i < n:
            ttype, val = tokens[i]
            upper_val = val.upper() if ttype == "WORD" else ""

            if upper_val in ("FROM", "JOIN", "INTO", "UPDATE", "TRUNCATE", "USING"):
                # Scan comma-separated table references after FROM, or single table after JOIN/INTO/UPDATE/etc.
                j = i + 1
                while j < n:
                    if tokens[j][0] == "WORD" and tokens[j][1].upper() in (
                        "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "OUTER", "CROSS", "FULL",
                        "ON", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "UNION",
                        "SET", "VALUES", "RETURNING", "USING",
                    ):
                        break
                    if tokens[j] == ("PUNCT", ";") or tokens[j] == ("PUNCT", ")"):
                        break
                    if tokens[j] == ("PUNCT", "("):
                        # Subquery or column list; let outer loop descend inside
                        break
                    rel_name, next_j = read_relation_name(j)
                    if rel_name:
                        tables.add(rel_name)
                    j = next_j
                    # Skip table alias (AS alias or bare alias)
                    if j < n and tokens[j][0] == "WORD" and tokens[j][1].upper() == "AS":
                        j += 2
                    elif j < n and tokens[j][0] in ("WORD", "IDENT") and tokens[j][1].upper() not in (
                        "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "OUTER", "CROSS", "FULL",
                        "ON", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "UNION", "SET", "VALUES", "RETURNING",
                    ):
                        j += 1
                    if upper_val == "FROM" and j < n and tokens[j] == ("PUNCT", ","):
                        j += 1
                        continue
                    break

            elif upper_val in ("DROP", "ALTER", "CREATE", "TABLE"):
                # Handle DROP TABLE [IF EXISTS] name / ALTER TABLE name / CREATE TABLE name
                j = i + 1
                if upper_val in ("DROP", "ALTER", "CREATE") and j < n and tokens[j][0] == "WORD":
                    if tokens[j][1].upper() in ("TABLE", "SCHEMA", "VIEW"):
                        j += 1
                if j + 1 < n and tokens[j][0] == "WORD" and tokens[j][1].upper() == "IF":
                    j += 1
                    if j < n and tokens[j][0] == "WORD" and tokens[j][1].upper() == "EXISTS":
                        j += 1
                elif j + 2 < n and tokens[j][0] == "WORD" and tokens[j][1].upper() == "IF" and tokens[j + 1][1].upper() == "NOT":
                    j += 3
                rel_name, _ = read_relation_name(j)
                if rel_name:
                    tables.add(rel_name)

            i += 1

        return sorted(list(tables))

    @classmethod
    def detect_sensitive_fields(cls, query: str) -> List[str]:
        """Detects sensitive column/field identifiers from non-literal SQL tokens."""
        tokens = cls.tokenize(query)
        found: Set[str] = set()
        for ttype, val in tokens:
            if ttype in ("WORD", "IDENT"):
                clean = val.strip('`"\'').lower()
                if clean in SENSITIVE_FIELD_NAMES:
                    found.add(clean)
        return sorted(found)

    @classmethod
    def analyze(cls, query: str) -> QueryAnalysis:
        action = cls.extract_action(query)
        tables = cls.extract_tables(query)
        sensitive = cls.detect_sensitive_fields(query)
        is_ddl = action.startswith("DDL")

        return QueryAnalysis(
            raw_query=query,
            action=action,
            tables=tables,
            is_sensitive=len(sensitive) > 0,
            sensitive_fields_found=sensitive,
            is_ddl=is_ddl
        )
