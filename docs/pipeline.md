# NetVuln RAG pipeline

```mermaid
flowchart LR
    N[NVD pages] --> R[Normalized records] --> C[Source-linked chunks]
    C --> B[Local BM25]
    C --> V[E5-base vectors in Qdrant]
    Q[Question and optional inventory] --> P[Scope and parser]
    P --> M[Version matching]
    R --> M
    P --> H[Semantic retrieval]
    B --> H
    V --> H
    H --> A[Validated answer with citations]
    M --> A
```

## 1. Collect NVD records

The [crawler](../src/data_pipeline/crawl.py) reads the configured products and CPEs. Each run stores JSON pages and a manifest under `data/raw/<product>/nvd/<run-id>/`. A release-specific crawl uses `cpeName` and `isVulnerable`. A product crawl uses `virtualMatchString` with the primary CPE and aliases such as `f5:nginx` and `f5:nginx_open_source`.

For evaluation, build the index from the independent [product snapshot](../data/reference/nvd/product-kb/2026-12-11/manifest.json). Keep version-specific queries and their `nvd_query_versions` separate for scoring. A version match only establishes that a published rule covers the release. Package backports, components and deployment settings may change a device verdict.

## 2. Normalize, split and verify

The [NVD adapter](../src/data_pipeline/nvd.py) and [processor](../src/data_pipeline/process.py) store one `VulnerabilityRecord` per product and CVE. The record includes a description, CVSS, source references and `effective_rules` with inclusive or exclusive CPE bounds. Read the active `vulnerabilities.jsonl` and `chunks.jsonl` paths from the processed manifest. Reading every historical run would duplicate evidence.

**Conditional RouterOS rules.** The adapter keeps the comparable release bounds and stores unresolved conditions separately in `conditional_cpes`. A matching version can require an edition, update, environment or calendar date. The matcher excludes incompatible versions. A direct release question can specify an exact software edition, for example `RouterOS 7.12 software edition=ltr`. This can resolve an edition-only branch. A device query uses inventory and cannot establish the device edition from the user's wording. A date boundary requires independent evidence. Negated entries and environment-only CPEs cannot establish a vulnerable match.

The response puts unresolved matches in `unverified_cve_candidates` with `status="unverified_conditions"`, conditions and a source URL. The confirmed list and its citations exclude these entries. With only unresolved candidates the system returns `insufficient_evidence`. Reprocess raw NVD data when upgrading, since archived normalized records lack these branches.

**Current E5-base budget.** Count the prefix, header, body and special tokens together. The 256-token setting yielded 394 overview chunks and 1,547 rule chunks after reprocessing all six products. See the [selection and limitations](decisions.md). The counts below describe the earlier three-product snapshot.

| Section | Source and splitting policy | 11 December snapshot |
| --- | --- | ---: |
| `overview` | Description, score, CWE and applicability notes. Repeat the CVE and product header. | 526 |
| `applicability` | One rule with its source text. Repeat the scope and version bounds if evidence spans multiple parts. | 1,992 |
| `remediation` | Created only when a rule supplies explicit `fixed_versions` and source evidence. | 0 |

**What the raw data says about fixes.** Of 322 raw product records, 119 contained at least one reference tagged `Patch` (498 reference entries before URL deduplication). One had an `evaluatorSolution` field. The [OpenSSH CVE-2023-25136 description](../data/reference/nvd/product-kb/2026-12-11/openssh/cves/page_0001.json) explicitly names OpenSSH 9.2 as a fix. The description remains searchable in an overview. The NVD adapter does not populate structured fixed versions from prose. A patch link points to a document whose contents still need verification. An exclusive upper bound alone cannot establish a patched release. The snapshot preserves 3,786 deduplicated reference URLs across 321 records.

**Earlier MiniLM budget.** For `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2`, set `CHUNK_MAX_TOKENS=128` and unset character limits and overlap. Count the embedding document prefix, repeated header, body and tokenizer special tokens together, with truncation disabled. The [chunker](../src/data_pipeline/chunker.py) prefers sentence boundaries, then whitespace, then a smaller character span. It preserves body order with no overlap in this mode. The previous layout had 150 overlength descriptions out of 322. The new 2,518 chunks have a maximum of 128 tokens, zero overflows and 322/322 exact reconstructions after removing repeated headers. This checks preservation. [Ranking quality is measured separately](experiment-results.md).

For character-based runs use `CHUNK_SECTIONS`, `CHUNK_MAX_CHARS` and `CHUNK_OVERLAP_CHARS` or the corresponding CLI flags. CLI values take precedence. Regenerate the chunks and use a new collection whenever the model, prefixes or splitting policy change. [Chunk configuration](../src/data_pipeline/README.md#create-chunks)

## 3. Index the chunks

The [indexer](../src/data_pipeline/index.py) adds `EMBEDDING_DOCUMENT_PREFIX`, encodes batches, normalizes vectors and stores one point per chunk with cosine similarity. Cloud inference can also encode documents. The English online run used local MiniLM encoding and a separate Qdrant Cloud collection with 384 dimensions. Only public NVD content and associated metadata were uploaded. Keep the corresponding local snapshot available for BM25 and hydration of Qdrant hits.

## 4. Decide whether to retrieve

An identifier is optional for release and device lists. The [router replay](../data/nt539/README.md#intent-routing) correctly classified just 6/26 device questions with examples. The prompt includes service status and whether a running release is known. The application remains responsible for resolving the actual observation.

With an explicit Ollama tag in `RAG_SCOPE_MODEL`, [ScopeRouter.decide](../src/rag/generation/scope.py) uses Ollama with a JSON schema. The English system instruction defines the six actions and treats question and inventory values as data. Serving adds seven examples. The instruction-only benchmark omits the examples. The model receives the question, optional explicit device ID and compact inventory with device IDs, product IDs, aliases and groups. The backend checks the observed version, snapshot freshness and target identity.

| Example input | JSON action | Backend decision |
| --- | --- | --- |
| Which published CVEs affect OpenSSH 9.7p1? | `version` | Match the product and release. |
| Which published CVEs affect WEB? | `device` | Resolve WEB and check the running service. |
| What is CVE-2024-6387? | `public_cve` | Describe the record with a source if present. |
| Which vulnerabilities affect nginx? | `out_of_scope` | Require a release or a named device. |
| Draw my network topology. | `out_of_scope` | Stop before retrieval. |
| Which CVEs affect the server? | `clarify` | Ask for a unique target. |
| Which CVEs affect all my devices? | `multiple` | Ask for one device in the current serving path. |

The JSON response contains one key, for example `{"action":"device"}`. Invalid output leads to clarification. The separate full-schema [QueryTarget](../src/rag/query_routing.py) remains available for older experiments. Without the optional scope model the parser and deterministic checks still run. [Inventory details](system-and-inventory.md)

## 5. Retrieve and match

The [parser](../src/rag/retrieval/parser.py) extracts product, version, CVE ID, year and severity. The [retriever](../src/rag/retrieval/retriever.py) uses the same encoder as indexing with `EMBEDDING_QUERY_PREFIX` when it needs a query vector.

* A CVE detail request uses an exact local lookup. A release check uses [VersionMatcher](../src/rag/retrieval/version_matcher.py).
* For semantic queries, BM25 scores local chunks and Qdrant ranks dense vectors. Reciprocal Rank Fusion sums `1 / (60 + rank)` over the lists containing a chunk. The online test asked for 10 results and pooled 30 candidates per branch. A separate experimental cross-encoder reads each query and candidate text together.
* For release lists, `hybrid_cpe` ranks version matches, while `hybrid_structured` preserves the entire confirmed set. Records without CPE evidence can appear in `unverified_cve_candidates`.

## 6. Generate and verify citations

[RAG](../src/rag/generation/pipeline.py) labels evidence with source IDs such as `[S1]`, validates asserted CVEs and source labels, and resolves URLs from the evidence. The [response](../src/rag/generation/answers.py) exposes `verdict`, `asserted_cves`, `affected_cves` and `citations`. Insufficient evidence requires abstention. In [structured mode](../src/rag/generation/structured_version_answer.py), code produces the full CVE list and NVD URLs. An optional model writes a summary. `context_truncated` signals that only part of the list fit the summary prompt.

## Run from the repository root

Activate the project environment and configure the [required settings](../src/config/README.md#set-up-the-environment). This live example uses OpenSSH and a prepared index bundle. The push step writes to the configured collection.

```powershell
python src/config/check.py --stage crawl
python src/data_pipeline/crawl.py --product openssh
python src/data_pipeline/process.py --product openssh --normalize-only
python src/data_pipeline/process.py --chunks-only
python src/data_pipeline/index.py --stage prepare
python src/data_pipeline/index.py --stage push
python -m rag.generation.pipeline --text "Which CVEs affect OpenSSH 9.7p1?"
```

For repeatable evaluation, use the [frozen snapshot](../src/data_pipeline/README.md#audit-the-frozen-product-snapshot) and the [evaluation guide](evaluation.md).


### Shared model routing

Set `RAG_SCOPE_MODEL=shared` to route through the same client and provider as the answer, including a request-level provider override. The client sends the question and reduced inventory to that provider. Use this option only where the provider can receive that information. Ollama uses schema-constrained output. Other providers receive the routing instructions and the server validates the six-action JSON contract. Invalid responses cause clarification before retrieval. Leaving the option empty keeps rule-only routing. The shared Kaggle experiment uses a local Qwen2.5 checkpoint with constrained decoding before any answer adapter is applied.
