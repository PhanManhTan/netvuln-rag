# NetVuln design decisions from NVD to a cited answer

**Which published vulnerabilities affect MikroTik RouterOS 7.12?** In the [recorded application run](../evaluation/notebooks/embedding/embedding-application.ipynb), only **one of nine** reference CVEs appeared in the initial top 20 for this English question. Checking the full product records found **six version matches**. Three more records needed a software edition or a date check. The answer displayed both groups with links.

**Retrieval ranks evidence. Version rules determine which CVEs qualify. The answer builder preserves the source of each claim.** A version match alone cannot establish whether a particular device has a vulnerable configuration or an unpatched package.

This guide follows [`POST /ask`](../src/api/main.py) and the [starter configuration](../.env.example) at [revision `e5b1e21`](https://github.com/PhanManhTan/netvuln-rag/tree/e5b1e21). The [evaluation guide](evaluation.md#bilingual-embedding-and-routeros-study) records the data revision, splits and reproduction commands.

## End-to-end flow

```mermaid
flowchart TD
    subgraph Build ["Build the knowledge base"]
        P["products.json"] --> N["NVD pages and crawl manifests"]
        N --> R["One record per product and CVE"]
        R --> C["Source-linked sections and token windows"]
        C --> B["Local chunks and BM25"]
        C --> E["E5-base embeddings in Qdrant"]
    end
    Q["Question and optional device ID"] --> S{"Parse and check scope"}
    S -->|Outside scope or ambiguous| Stop["Reject, clarify or abstain"]
    S -->|Device| I{"One fresh running service?"}
    I -->|No| Stop
    I -->|Yes| T{"Resolved request"}
    S -->|Release or CVE| T
    T -->|Release list| H["BM25 and dense search fused by RRF"]
    B --> H
    E --> H
    H -->|Initial order| M["Check every eligible product record"]
    R -->|Version rules| M
    M --> V["Rerank confirmed records and separate pending conditions"]
    V --> L["Render matches and pending items separately"]
    T -->|One CVE| D["Exact lookup or CVE and version check"]
    C -->|Local evidence| D
    D -->|Evidence available| G["Build prompt, generate and validate claims"]
    D -->|Only conditional evidence| L
    D -->|No evidence| Stop
    L --> A["Cited answer and decision trace"]
    L -->|When enabled| U["Validate optional LLM summary"]
    U --> A
    G --> A
```

**Three limits serve different purposes.** The encoder sees up to 256 tokens per chunk. Retrieval uses 20 initial candidates. Generation uses a 6,000-character evidence budget. None of these limits caps the confirmed list returned by the structured renderer.

## 1. Decide what the knowledge base covers

The [build command](../src/data_pipeline/prepare.py) collects public advisories once and prepares a searchable snapshot. The National Vulnerability Database (NVD) provides stable CVE identifiers, product criteria and URLs that a reader can check. Queries use the last indexed snapshot, so newly published or corrected advisories require a refresh.

[`products.json`](../src/config/products.json) supplies product names, aliases and Common Platform Enumeration (CPE) identifiers. The [crawler](../src/data_pipeline/nvd.py) uses two collection strategies because the project covers both selected releases and whole product families.

| Catalog entry | What is collected | Why it matters |
| --- | --- | --- |
| OpenSSH, OpenVPN Community, FortiOS | 16 configured releases using `cpeName` and `isVulnerable` | Keeps collection bounded. Each result applies to the sampled query. Coverage outside those releases is uncertain. |
| BIND, nginx, MikroTik RouterOS | Product families using `virtualMatchString`, including both nginx CPE names | A single record can cover several releases. The matcher must interpret its configuration rules. |

The crawler saves the original pages, query parameters, counts and completion state. The processor rejects a partial crawl. Keeping the pages lets us correct a parser and replay the same evidence even if NVD changes later.

The [frozen catalog](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/26682f167fc2e364790b5f97557b277f846fc375/catalog-v1) contained 819 returned entries across 20 pages. The same CVE can recur in several release queries. Five OpenSSH queries, for example, returned 162 entries that became 35 product-specific records.

| Stage | Output for the six-product application index |
| --- | ---: |
| Raw NVD entries, including repeats | 819 |
| Distinct product and CVE records | 349 |
| Overview chunks | 394 |
| Applicability chunks | 1,547 |
| Remediation chunks | 0 |
| Total indexed vectors | 1,941 |

## 2. Preserve rules and source links before splitting text

The [NVD adapter](../src/data_pipeline/nvd.py) normalizes each product and CVE into a [`VulnerabilityRecord`](../src/data_pipeline/schemas.py). It keeps the description, publication date, CVSS scores by version, weaknesses, references, source URL and applicability evidence. The [processor](../src/data_pipeline/process.py) writes `vulnerabilities.jsonl` and `chunks.jsonl`, then publishes a manifest with file paths and SHA-256 hashes. Loading both through that manifest prevents mixing records from one run with text from another.

Two representations serve different questions. Text helps find an advisory about a symptom. Structured fields let the application evaluate an exclusive upper bound, filter by year and attach the correct URL without asking a model to infer those facts from prose.

- **Exact release queries** retain the releases that returned each CVE. The normalizer creates literal matches instead of extrapolating a continuous range between sampled releases.
- **Product queries** retain supported CPE bounds and conditions. A CPE marked `vulnerable=false` can describe an environment dependency. It cannot establish that the target is safe.
- **Source authority** stays attached to the rule. Approved RouterOS records and optional FortiGuard data can add vendor evidence. The six-product application run used public NVD data. A reference tagged `Patch` supplies a link. The processor requires explicit fixed-version evidence to create a remediation rule.

## 3. Split by evidence type, then by token budget

The [chunker](../src/data_pipeline/chunker.py) keeps each chunk attributable to one source. A fixed window over a whole JSON page could separate a rule from its CVE or combine two advisories under one citation.

| Section | Contents | Purpose |
| --- | --- | --- |
| `overview` | CVE, product, description, CVSS, CWE and applicability notes | Find a document from a question that omits its CVE ID. |
| `applicability` | One effective rule, its status, coverage and supporting text | Keep the release bounds visible next to the evidence. |
| `remediation` | Explicit fixed versions and supporting text, when available | Avoid turning a range boundary into an unsupported upgrade recommendation. |

The same number of characters can produce different token counts across encoders. To prevent silent truncation during embedding, the selected tokenizer counts the document prefix, repeated header, body and special tokens together. The splitter prefers sentence boundaries, then spaces, then a smaller character span. It repeats the identity and rule header on each part and uses **no body overlap**. This limits duplicate evidence and lets us reconstruct the original overview by removing repeated headers.

[Notebook 01](../evaluation/notebooks/embedding/embedding-chunks.ipynb) checked nine encoder and budget combinations. All preserved overview text and source links. For E5-base at 256 tokens, 36 of 1,897 original sections exceeded the budget before splitting and zero exceeded it afterward. The archived records produced **1,942 chunks**. Reprocessing the raw pages moved the calendar limit for `CVE-2021-3014` into conditional evidence, leaving **1,941 chunks** in the application. This audit tested preservation. A comparison of overlap policies would require a separate retrieval experiment.

## 4. Choose the encoder and build the index

Questions arrive in English and Vietnamese, while the descriptions are primarily English. We compared multilingual encoders using their own tokenizers. [Notebook 02](../evaluation/notebooks/embedding/embedding-search.ipynb) held the product, questions, search method and depth constant while choosing a budget per encoder on Dev. Hit@1 was the primary metric because the goal was to put a relevant advisory in the first position. Ties used MRR@5, then Recall@5, then the smaller budget. Both translations of a topic stayed in the same split.

| Encoder | Budgets tried | Selected | Dev Hit@1 | Test Hit@1 | Test Recall@5 | Raw vectors |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| MiniLM | 128 | 128 | 29/36 | 69/84 | 97.02% | 3.22 MiB |
| **Multilingual E5-base** | 128, 256, 384, 512 | **256** | **31/36** | **73/84** | 96.43% | 5.69 MiB |
| BGE-M3 | 128, 256, 384, 512 | 384 | 30/36 | 72/84 | **98.21%** | 7.45 MiB |

All three application profiles tied on Dev at 88/96 exact answers and 724/770 correctly cited occurrences. First-place document ranking broke the tie. For E5-base the four budgets produced **29, 31, 30 and 30** first hits on Dev. That is why the deployed budget is 256 even though [E5-base](https://huggingface.co/intfloat/multilingual-e5-base) accepts longer inputs.

On Test all three ranked the expected document first on 40/42 English questions. The Vietnamese counts were 29 for MiniLM, 33 for E5-base and 32 for BGE-M3. The lead over BGE-M3 is one question. BGE-M3 recovered more of the expected evidence within five results. These 42 paired Test topics have appeared in previous experiments.

The [indexer](../src/data_pipeline/index.py) encodes each chunk with the prefix `"passage: "` into a normalized 768-dimensional vector. Queries use `"query: "` in both languages. Qdrant supports cosine similarity, product filters and grouping by CVE. Grouping prevents a long advisory with many chunks from filling the release shortlist. Each returned ID resolves to local text from the same snapshot used by BM25. Changing the encoder, prefixes or boundaries requires rebuilding the paired index. Vector sizes above exclude model weights, metadata and database overhead.

## 5. Resolve the request before searching

[`RAG.ask()`](../src/rag/generation/pipeline.py) first calls the [parser](../src/rag/retrieval/parser.py) without assuming a default product. It recognizes aliases, releases, CVE IDs, publication year, severity, CVSS version and question language. It removes CVSS versions from the release text so a request for CVSS 3.1 does not introduce another software version.

| Question | Decision | Reason |
| --- | --- | --- |
| Which vulnerabilities affect BIND 9.18.41? | Release list | Product and version are explicit. The user can omit the term CVE. |
| Which vulnerabilities affect BIND? | `out_of_scope` | A product name alone cannot identify a release or machine. |
| Which vulnerabilities affect NS01? | Resolve inventory | A unique, fresh observation can supply the product and running release. |
| What is CVE-2024-6387? | Exact local lookup | The ID identifies an advisory. No installed version is implied. |
| Does CVE-2024-6387 affect OpenSSH 9.8p1? | Single-CVE version check | Evaluate the named record for that release. |
| Compare OpenSSH 9.7p1 and 9.8p1. | `clarification_needed` | The serving path handles one target per request. |

**Routing uses rules by default.** With `RAG_SCOPE_MODEL` unset, the [scope checks](../src/rag/generation/scope.py) run without a model call. Setting it to `shared` sends the question and reduced inventory to the configured generation provider. An explicit Ollama tag selects a separate router. The bilingual instruction and few-shot examples request one JSON action from `version`, `device`, `public_cve`, `multiple`, `clarify` or `out_of_scope`. This limits the model to classifying intent. Code resolves identifiers and versions from the original question or Collector data. Invalid action JSON leads to clarification. Rules avoid an extra provider call and keep the routing inventory local.

**Inventory supplies observations.** The [service selector](../src/rag/inventory.py) checks device identity, snapshot consistency, collection status, freshness and one matching running service with a known version. The default age limit is 300 seconds. The observed release takes precedence over a release in the question. A user-supplied RouterOS edition is cleared for device checks. Missing or stale evidence can produce `insufficient_evidence` before retrieval.

## 6. Rank evidence according to the request

The [retriever](../src/rag/retrieval/retriever.py) has several paths. A known CVE can be looked up exactly. A CVE with a release uses the matching record and its version decision. A release list uses `hybrid_structured`. The standalone semantic search path and the document-ranking benchmark can search by topic. A topic-only benchmark question can therefore rank well and still be out of scope at `/ask`.

### Why combine BM25, dense retrieval and a cross-encoder?

1. [BM25](../src/rag/retrieval/bm25.py) rewards exact terms such as product names, identifiers and protocol names. Its tokenizer retains internal dots and hyphens.
2. Dense retrieval compares the question with the indexed passages in a multilingual vector space. It can retrieve related wording across languages.
3. Reciprocal Rank Fusion (RRF) adds `1 / (60 + rank)` for each list containing a candidate, counting from rank 1. Using positions avoids treating a BM25 score and a cosine similarity as interchangeable. At `TOP_K=20` each branch can contribute up to 60 candidates before fusion. Release-list priorities group by CVE. General semantic search fuses by chunk.
4. The cross-encoder `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1` reads each question and candidate together. It can distinguish passages that share terms but describe different conditions. Its cost grows with the number of pairs scored.

**Document-ranking experiment.** Notebook 02 searches overview chunks for a known product. The reranked variant scores the fused shortlist, then keeps the first appearance of each distinct CVE. The expected IDs are withheld from the search.

| Method on the same E5-base chunk boundaries | Test Hit@1 | Recall@5 | MRR@5 |
| --- | ---: | ---: | ---: |
| BM25 | 62/84 | 83.33% | 0.771 |
| Dense | 54/84 | 80.95% | 0.706 |
| Hybrid with RRF | 62/84 | 90.48% | 0.803 |
| Hybrid with RRF and reranking | **73/84** | **96.43%** | **0.913** |

Fusion improved top-five coverage over BM25 while matching its first-place count. Reranking added 11 first hits overall. The [earlier English catalog experiment](../evaluation/notebooks/catalog-validation/catalog-validation.ipynb) favored BM25 on questions drafted from descriptions. The experiments used different questions and indexes. The API accepts a request-level `top_k` from 1 to 20. K=20 uses the largest initial shortlist allowed by that interface. The bilingual comparison held K and the RRF offset fixed, so it cannot establish an optimal value for either.

**Serving a release list.** The top 20 establish an initial order. The matcher then checks every record eligible under the product, year, severity and CVSS filters. The cross-encoder reorders the full set of source-backed matches using their descriptions. It cannot add a CVE, change a version decision or invent a URL. The generic semantic retrieval path uses RRF without this automatic final pass.

**Why check beyond K?** In the [earlier 36-question release experiment](../evaluation/notebooks/retrieval-validation/retrieval-validation.ipynb), filtering the shortlist removed 418 incorrect candidates but still found just 302/694 required occurrences. Checking all eligible records recovered the other 392. This extra work is feasible for 349 records. A much larger catalog would warrant measuring the cost of the full pass.

## 7. Decide applicability and keep unresolved conditions visible

[`VersionMatcher`](../src/data_pipeline/versioning.py) evaluates literal releases, numeric ranges, branch constraints and inclusive or exclusive bounds. For OpenSSH, a CPE can store `9.8` and the update `p1` separately. Treating `9.8p1` as a floating-point number would lose the update. If matching rules disagree, vendor rules take precedence over NVD rules, then priority resolves rules within the selected authority. Equally ranked contradictions return `unknown`. A missing rule cannot justify `not_affected`.

For RouterOS, the adapter retains comparable version bounds and stores unresolved edition, update, environment or date checks separately. A direct query with `software edition=ltr` can resolve an edition-only condition. An additional environment requirement still needs evidence. The adapter excludes negated branches from positive matches. A calendar date such as `2021-01-04` cannot be compared numerically with release `7.12`.

| Result from [six RouterOS release queries](../evaluation/notebooks/embedding/routeros-review.ipynb) | Archived | Reprocessed |
| --- | ---: | ---: |
| Version matches | 74 | 74 |
| Linked entries awaiting verification | 0 | 52 |
| Missing CVE and release pairs | 52 | 0 |

The 126 pairs measure membership in archived NVD queries. All 52 recovered pairs remain outside `affected_cves`. The response puts them in `unverified_cve_candidates` with `unverified_conditions`, the outstanding checks and a source URL. Records without NVD configurations have a separate, depth-limited candidate search and the status `unverified_missing_cpe`.

## 8. Generate the answer and validate the citations

The [API](../src/api/main.py) creates `RAG()`. The starter provider for model calls is Groq with `openai/gpt-oss-120b`. The request can override the provider. This is a configurable service choice. The experiments below do not compare hosted providers.

### Release list or resolved device list

The [structured renderer](../src/rag/generation/structured_version_answer.py) assigns a label to each confirmed record and writes the CVE, severity, publication date and URL directly. The following excerpt shows the first version match and one pending entry from the archived English answer for RouterOS 7.12.

```text
[S1] CVE-2018-5951 | HIGH | 2020-03-02 | https://nvd.nist.gov/vuln/detail/CVE-2018-5951

CPE conditions pending verification
- CVE-2021-3014 | version_end_including=2021-01-04 | https://nvd.nist.gov/vuln/detail/CVE-2021-3014
```

The renderer completes the list before budgeting the optional summary. For the summary, the API sends the original question and up to 6,000 characters of compact CVE, severity and date rows. This character limit is independent of the 256-token embedding budget. A short summary can be prefixed to the list. Unsupported severity claims, IDs, URLs, numbers and other disallowed wording cause the summary to be discarded. A failed summary leaves the cited list intact. `context_truncated` describes the summary input. With only pending candidates, the response reports `insufficient_evidence`.

### CVE explanation or individual version check

The [prompt builder](../src/rag/generation/pipeline.py) combines the [system and user templates](../src/rag/generation/prompts.json), original question, relevant device facts, version decisions and labeled evidence blocks that fit the context budget. With no sources it abstains. Otherwise it asks for one JSON object containing `verdict`, an `answer` string, `asserted_cves` and `affected_cves`.

The prompt requests an answer in the question’s language and permits severity or remediation advice only when supported. `asserted_cves` records the CVEs discussed in substantive claims. `affected_cves` contains the subset supported as affecting the requested release. This distinction lets the answer discuss a CVE that an explicit rule excludes without counting it as a positive match.

The [answer validator](../src/rag/generation/answers.py) checks IDs against the supplied evidence and checks source labels next to each claim. For example, a real CVE followed by another CVE's valid label still fails. Returned URLs come from the source mapping. Unsupported IDs, links or labels cause abstention. A structured verdict conflicting with a single version decision also triggers abstention. Malformed structured output is an error. The parser still accepts legacy prose, and these checks cannot verify every natural-language statement.

Inspect `parsed_query`, `matches`, `ranked_retrieved_cves`, `prompt_cves` and `citations` to locate where evidence was lost. For a structured list, `ranked_retrieved_cves` describes the final ranked evidence. The [application benchmark](../evaluation/benchmarks/embedding_application.py) separately captures the initial shortlist.

## 9. What the end-to-end results justify

**Current bilingual application.** [Notebook 04](../evaluation/notebooks/embedding/embedding-application.ipynb) ran the rules router, synthetic inventory, in-memory Qdrant, full matcher and structured renderer with the optional summary disabled. Test contained 138 list requests and 48 controls.

| Encoder | Required CVE occurrences in top 20 | Correctly cited after matching | Exact answers |
| --- | ---: | ---: | ---: |
| MiniLM 128 | 764/1,636 | 1,550/1,636 | 166/186 |
| E5-base 256 | **810/1,636** | 1,550/1,636 | 166/186 |
| BGE-M3 384 | 746/1,636 | 1,550/1,636 | 166/186 |

E5-base retrieved the highest number of required IDs in the shortlist. Exhaustive checking brought all three to **89.25% exact answers**, **100% citation precision** (1,550/1,550) and **94.74% citation coverage** (1,550/1,636). The remaining 86 occurrences were pending across 20 RouterOS questions. Translations and filtered variants can count the same CVE again. They explain why the application count differs from the 52 distinct release pairs in the audit.

Exactness requires the expected status and the same unordered set of confirmed IDs. A pending ID therefore counts as a miss against the NVD query set. The 166 exact answers include 48/48 controls, 68/68 questions replaying ingestion queries and 50/70 questions using separate release queries. Replaying the same queries checks consistency and provides weaker evidence of generalization.

### Where Qwen, SFT and GRPO fit

The [generation notebook](../evaluation/notebooks/generation-validation/generation-validation.ipynb) asks a separate question. How faithfully can Qwen3.5-2B write a list when the backend has already supplied all 587 required source links? It used the **earlier MiniLM index and 39 English questions**, including 12 scope controls. The [baseline](../evaluation/benchmarks/generation_validation.py) received the question and any supplied inventory. The three RAG conditions shared the same routing decisions and verified evidence.

| Generation condition | Exact answers | CVE recall | Citation precision | IDs absent from frozen catalog |
| --- | ---: | ---: | ---: | ---: |
| Qwen only | 4/39 | 0.00% | Undefined | No IDs emitted |
| RAG + Qwen | 31/39 | 87.73% | 96.23% | 4/592 |
| RAG + supervised LoRA | 33/39 | 88.42% | 87.68% | 11/610 |
| RAG + supervised LoRA + GRPO | 33/39 | 88.42% | 87.68% | 11/610 |

Supervised fine-tuning (SFT) trained a [rank-8 LoRA adapter](../data/nt539/end_to_end/qwen35/build_qwen35.py) on 144 examples to teach the answer format and evidence use while keeping the base weights fixed. [Group Relative Policy Optimization (GRPO)](../data/nt539/end_to_end/qwen35/adapt.py) continued updating the adapter. It sampled four answers per training prompt, compared their [rewards](../training/p0_reward.py) within each group and skipped truncated or constant-reward groups. The reward favors correct verdicts, complete sets and valid citations. Missing IDs, unsupported IDs and wrong links reduce it. Only [seven of sixteen groups](../data/nt539/end_to_end/qwen35/README.md#results-and-limitations) produced an update during training. The table uses the generation notebook’s own replay with the saved adapters. The adapter training report describes a separate run.

SFT completed two more lists than base RAG but reduced citation precision. GRPO tied SFT on these metrics. An ID absent from a frozen catalog needs review because the catalog has a cutoff date. Even with every required source available, the best generator produced incomplete answers for 6/27 lists. That is the main reason to render the verified set in code and let the model summarize it.
