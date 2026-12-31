"""Hybrid BM25 + Foreign-Key Graph-Hop Schema Linker (Spider 2.0 / BIRD frontier)."""

from __future__ import annotations

import math
import re
from collections import Counter, deque
from typing import Any

from pydantic import BaseModel, Field

from verisql_mcp.models import UserIdentity
from verisql_mcp.security.policy_engine import PolicyEngine
from verisql_mcp.semantic.catalog import BusinessMetric, SemanticCatalog, VerifiedJoin
from verisql_mcp.semantic.profiler import ProfiledSchema

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


class LinkedTableView(BaseModel):
    """Policy-filtered schema view for a single relevant table."""

    table: str
    relevance_score: float
    description: str = ""
    allowed_operations: list[str] = Field(default_factory=list)
    rls_active: bool = False
    columns: list[dict[str, Any]] = Field(default_factory=list)
    primary_keys: list[str] = Field(default_factory=list)
    business_rules: list[str] = Field(default_factory=list)
    known_enum_values: dict[str, list[Any]] = Field(default_factory=dict)


class LinkedSchemaContext(BaseModel):
    """Minimal connected subgraph & semantic context returned to Claude/Gemini."""

    query_intent: str
    tables: list[LinkedTableView] = Field(default_factory=list)
    recommended_joins: list[VerifiedJoin] = Field(default_factory=list)
    foreign_keys: list[dict[str, str]] = Field(default_factory=list)
    matching_metrics: list[BusinessMetric] = Field(default_factory=list)
    glossary_notes: list[str] = Field(default_factory=list)
    omitted_table_count: int = 0


class HybridGraphSchemaLinker:
    """
    Retrieves only the minimal policy-authorized connected table subgraph for a
    natural-language question using BM25 lexical scoring + atomic shortest-path
    FK bridge discovery.
    """

    def __init__(self, catalog: SemanticCatalog, policy_engine: PolicyEngine) -> None:
        self.catalog = catalog
        self.policy_engine = policy_engine

    def link(
        self,
        question: str,
        profile: ProfiledSchema,
        identity: UserIdentity,
        *,
        max_tables: int = 6,
    ) -> LinkedSchemaContext:
        budget = max(1, int(max_tables))
        q_tokens = _tokenize(question)

        # 1. Restrict universe strictly to tables this caller is authorized to see
        authorized_tables: list[str] = []
        access_map = {}
        for tname in sorted(profile.tables.keys()):
            acc = self.policy_engine.effective_table_access(identity, tname)
            if acc is not None:
                authorized_tables.append(tname)
                access_map[tname] = acc

        if not authorized_tables:
            return LinkedSchemaContext(query_intent=question)

        # 2. Match business metrics first (semantic layer anchors table selection)
        matched_metrics = self._match_metrics(q_tokens, set(authorized_tables))

        # 3. Build searchable corpus per authorized table (strictly excluding denied columns!)
        docs: dict[str, list[str]] = {}
        for tname in authorized_tables:
            tschema = profile.tables[tname]
            acc = access_map[tname]
            t_sem = self.catalog.tables.get(tname)
            parts: list[str] = [tname, tname.replace("_", " ")]
            if t_sem:
                parts.append(t_sem.description)
                parts.extend(t_sem.synonyms)
                parts.extend(t_sem.business_rules)
            for col in tschema.columns:
                cl = col.name.lower()
                if cl in acc.denied_columns:
                    continue
                if acc.allowed_columns is not None and cl not in acc.allowed_columns:
                    continue
                parts.append(cl)
                parts.append(cl.replace("_", " "))
                if t_sem and cl in t_sem.columns:
                    parts.append(t_sem.columns[cl].description)
                    parts.extend(t_sem.columns[cl].synonyms)
                    parts.extend(t_sem.columns[cl].allowed_values)
            for col_name, col_vals in profile.enum_values.get(tname, {}).items():
                if col_name in acc.denied_columns:
                    continue
                if acc.allowed_columns is not None and col_name not in acc.allowed_columns:
                    continue
                parts.extend(str(v) for v in col_vals)
            docs[tname] = _tokenize(" ".join(parts))

        # 4. BM25 scoring
        scores = _bm25_score(q_tokens, docs)

        for metric in matched_metrics:
            for bt in metric.base_tables:
                bt_l = bt.lower()
                if bt_l in scores:
                    scores[bt_l] += 3.0

        # 5. Select top seeds, atomically add shortest Steiner FK bridges, then fill budget
        ranked = sorted(authorized_tables, key=lambda t: (-scores.get(t, 0.0), t))
        if not q_tokens or all(scores.get(t, 0.0) == 0.0 for t in ranked):
            selected = ranked[:budget]
        else:
            positive = [t for t in ranked if scores.get(t, 0.0) > 0.0]
            seeds = positive[: max(1, min(3, budget))]
            selected_set = set(seeds)

            # Compute all candidate bridges, shortest new-hop count first, add atomically
            candidate_paths: list[list[str]] = []
            for i in range(len(seeds)):
                for j in range(i + 1, len(seeds)):
                    path = _shortest_path(
                        profile.adjacency, seeds[i], seeds[j], set(authorized_tables)
                    )
                    if path:
                        candidate_paths.append(path)
            candidate_paths.sort(key=lambda p: len(set(p) - selected_set))
            for path in candidate_paths:
                new_hops = set(path) - selected_set
                if len(selected_set) + len(new_hops) <= budget:
                    selected_set.update(new_hops)

            # Fill remaining budget with additional positive-scoring tables, then 1-hop neighbors
            for tbl in positive:
                if len(selected_set) >= budget:
                    break
                selected_set.add(tbl)

            if len(selected_set) == 1 and budget > 1:
                seed = seeds[0]
                for nb in sorted(profile.adjacency.get(seed, set())):
                    if nb in access_map and len(selected_set) < budget:
                        selected_set.add(nb)

            selected = sorted(selected_set, key=lambda t: (-scores.get(t, 0.0), t))

        selected_set_final = set(selected)

        # 6. Build policy-sanitized LinkedTableViews (hiding denied columns completely!)
        linked_tables: list[LinkedTableView] = []
        for tname in selected:
            tschema = profile.tables[tname]
            acc = access_map[tname]
            t_sem = self.catalog.tables.get(tname)

            visible_cols: list[dict[str, Any]] = []
            for col in tschema.columns:
                cl = col.name.lower()
                if cl in acc.denied_columns:
                    continue
                if acc.allowed_columns is not None and cl not in acc.allowed_columns:
                    continue
                c_info: dict[str, Any] = {
                    "name": col.name,
                    "type": col.data_type,
                    "nullable": col.nullable,
                    "primary_key": col.primary_key,
                }
                if t_sem and cl in t_sem.columns and t_sem.columns[cl].description:
                    c_info["description"] = t_sem.columns[cl].description
                if cl in acc.masked_columns:
                    c_info["masked_strategy"] = acc.masked_columns[cl].value
                visible_cols.append(c_info)

            safe_enums = {
                k: v
                for k, v in profile.enum_values.get(tname, {}).items()
                if k not in acc.denied_columns
                and (acc.allowed_columns is None or k in acc.allowed_columns)
            }

            linked_tables.append(
                LinkedTableView(
                    table=tname,
                    relevance_score=round(scores.get(tname, 0.0), 3),
                    description=t_sem.description if t_sem else "",
                    allowed_operations=sorted(op.value for op in acc.allowed_operations),
                    rls_active=bool(acc.rls_predicates),
                    columns=visible_cols,
                    primary_keys=list(tschema.primary_keys),
                    business_rules=list(t_sem.business_rules) if t_sem else [],
                    known_enum_values=safe_enums,
                )
            )

        # 7. Filter FK edges & verified joins to the selected subgraph
        subgraph_joins = [
            vj
            for vj in self.catalog.verified_joins
            if vj.left_table.lower() in selected_set_final
            and vj.right_table.lower() in selected_set_final
        ]
        subgraph_fks = [
            {
                "from": f"{fk.source_table}.{fk.source_column}",
                "to": f"{fk.target_table}.{fk.target_column}",
            }
            for fk in profile.fk_edges
            if fk.source_table.lower() in selected_set_final
            and fk.target_table.lower() in selected_set_final
        ]

        return LinkedSchemaContext(
            query_intent=question,
            tables=linked_tables,
            recommended_joins=subgraph_joins,
            foreign_keys=subgraph_fks,
            matching_metrics=matched_metrics,
            glossary_notes=list(self.catalog.glossary_notes),
            omitted_table_count=max(0, len(authorized_tables) - len(selected)),
        )

    def _match_metrics(
        self, q_tokens: list[str], authorized_tables: set[str]
    ) -> list[BusinessMetric]:
        if not q_tokens:
            return [
                m
                for m in self.catalog.metrics
                if all(t.lower() in authorized_tables for t in m.base_tables)
            ]
        q_set = set(q_tokens)
        scored: list[tuple[int, BusinessMetric]] = []
        for metric in self.catalog.metrics:
            if not all(t.lower() in authorized_tables for t in metric.base_tables):
                continue
            m_tokens = set(
                _tokenize(
                    " ".join(
                        [metric.name, metric.display_name, metric.description, *metric.synonyms]
                    )
                )
            )
            overlap = len(q_set.intersection(m_tokens))
            if overlap > 0:
                scored.append((overlap, metric))
        scored.sort(key=lambda item: (-item[0], item[1].name))
        return [m for _, m in scored[:5]]


def _bm25_score(
    query_tokens: list[str],
    docs: dict[str, list[str]],
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> dict[str, float]:
    n_docs = len(docs)
    if n_docs == 0 or not query_tokens:
        return {doc_id: 0.0 for doc_id in docs}

    avg_dl = sum(len(toks) for toks in docs.values()) / max(1, n_docs)
    df: Counter[str] = Counter()
    tf_by_doc: dict[str, Counter[str]] = {}
    for doc_id, toks in docs.items():
        c = Counter(toks)
        tf_by_doc[doc_id] = c
        for term in c:
            df[term] += 1

    scores: dict[str, float] = {}
    for doc_id, toks in docs.items():
        dl = len(toks)
        score = 0.0
        tf = tf_by_doc[doc_id]
        for term in query_tokens:
            freq = tf.get(term, 0)
            if freq == 0:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            denom = freq + k1 * (1.0 - b + b * (dl / max(1.0, avg_dl)))
            score += idf * ((freq * (k1 + 1.0)) / max(1e-9, denom))
        scores[doc_id] = score
    return scores


def _shortest_path(
    adjacency: dict[str, set[str]], start: str, goal: str, allowed: set[str]
) -> list[str]:
    if start == goal:
        return [start]
    queue: deque[list[str]] = deque([[start]])
    visited = {start}
    while queue:
        path = queue.popleft()
        if len(path) > 4:
            continue
        curr = path[-1]
        for nb in sorted(adjacency.get(curr, set())):
            if nb not in allowed or nb in visited:
                continue
            nxt = [*path, nb]
            if nb == goal:
                return nxt
            visited.add(nb)
            queue.append(nxt)
    return []
