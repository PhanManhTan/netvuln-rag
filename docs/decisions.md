# NetVuln RAG from question to answer

**Example throughout** — “Which published vulnerabilities affect OpenSSH 9.8p1?”

List published CVEs for one release or observed device. Cite each match and say when evidence is missing. The [starter configuration](../.env.example) accepts English and Vietnamese questions.

**Example** follows one saved answer. **Measured** reports a complete evaluation set. **Design** explains a choice the experiment did not isolate.

## 0. The flow

```mermaid
flowchart TD
  subgraph Offline
    A[1. Crawl NVD] --> B[2. Normalize records] --> C[3. Split into chunks]
    C --> D[4. Embed passages] --> E[(5. Qdrant)]
    C --> F[5. Local BM25]
  end
  Q[Question] --> H[7. Parse and route]
  G[6. Collector] -->|Device questions| H
  H -->|Outside scope or ambiguous| X[Reject or clarify]
  H -->|Release list| I[8. Hybrid retrieval]
  E --> I
  F --> I
  B --> J[9. Check every eligible record]
  I -->|Initial order| J
  J --> K[10. Rerank matches]
  K --> L[11. Render list and citations]
  H -->|One CVE| P[Exact lookup and optional version check]
  P --> T[11. Generate and validate answer]
  L --> M[12. API response]
  T --> M
```

## 1. Crawl NVD

- **Use** the [NVD API client](../src/data_pipeline/nvd.py) and one [product catalog](../src/config/products.json). Save each JSON page and a manifest so the same data can be processed again.
- **Queries** — `cpeName` with `isVulnerable` for 16 selected OpenSSH, OpenVPN and FortiOS releases. `virtualMatchString` for the BIND, nginx and RouterOS product families.
- **Why** — NVD provides public source URLs and machine-readable product and version criteria. Release queries limit the data we need to collect, but coverage outside the sampled releases is uncertain.

## 2. Normalize one record per product and CVE

**Measured** — 819 entries on 20 pages became 349 records across six products. Five OpenSSH queries returned 162 entries covering 35 distinct CVEs. The [processor](../src/data_pipeline/process.py) merges repeated IDs within a product and keeps each source and matching release.

**Example** — an abbreviated [record](../src/data_pipeline/schemas.py) from the frozen snapshot.

```text
record_id       openssh:CVE-2024-6387
CVSS            3.1, 8.1 HIGH
weaknesses      CWE-362, CWE-364
query_versions  9.5p1, 9.6p1, 9.7p1, 9.8p1
source          https://nvd.nist.gov/vuln/detail/CVE-2024-6387
```

**Why** — code can check dates, severity and version bounds directly. A release appearing in a saved query can still conflict with vendor evidence, as shown in step 9.

## 3. Split the record into chunks

The [chunker](../src/data_pipeline/chunker.py) keeps the CVE, product and one source with every passage.

| Section | What it contains | Indexed chunks |
| --- | --- | ---: |
| `overview` | Description, CVSS, weaknesses and limitations | 394 |
| `applicability` | One version rule and its evidence | 1,547 |
| `remediation` | Explicit fixed versions with evidence | 0 |

**Example** — the start of one actual applicability chunk.

```text
CVE-2024-6387 OpenSSH: affected. Coverage: exact 9.8p1.
Evidence: NVD CVE API returned this CVE for cpe:2.3:a:openbsd:openssh:9.8:p1:*:*:*:*:*:* with isVulnerable.
```

**Why** — a sentence can lose its CVE or version when split. Repeat the header, split at sentence or word boundaries and count the prefix and special tokens. The body has no overlap. [All nine tested settings](../evaluation/notebooks/embedding/embedding-chunks.ipynb) preserved the overview text. Reprocessing one RouterOS date condition reduced the archived 1,942 chunks to **1,941**.

**Measured** — BM25 found the expected document first for 72/120 raw records, 82/120 descriptions, 81/120 unsplit overviews and 84/120 chunked overviews. Compare [all representations](../evaluation/notebooks/embedding/e5-ranking.ipynb) using the same bilingual questions.

## 4. Embed the text

- **Use** `intfloat/multilingual-e5-base` with `"passage: "` for documents, `"query: "` for questions and 768 normalized dimensions. Vietnamese questions can refer to English advisories.
- **Why 256 tokens?** On 36 Dev questions, E5-base ranked the right document first 29, **31**, 30 and 30 times at 128, 256, 384 and 512 tokens.
- **Measured** — [Test Hit@1](../evaluation/notebooks/embedding/embedding-search.ipynb) was **73/84** for E5-base, 72/84 for BGE-M3 and 69/84 for MiniLM. BGE-M3 had higher Recall@5. One question separates the top two.

## 5. Build two indexes

- **[Qdrant](../src/data_pipeline/index.py)** uses cosine similarity and filters by product or CVE. A stable UUID derived from the chunk ID lets an upsert replace that point.
- **[BM25](../src/rag/retrieval/bm25.py)** scores exact terms locally, preserving tokens such as `9.8p1` and `CVE-2024-6387`.
- **Design** — both use the same snapshot so a vector hit resolves to the right text and URL.

## 6. Read inventory for device questions

**Example** — skip inventory for an explicit release. For “Which CVEs affect SSH-A?”, the [Collector](../collector/README.md) supplies the running software and version.

**Why** — installed and running versions can differ. The [selector](../src/rag/inventory.py) requires a consistent, error-free snapshot no more than 300 seconds old by default and one matching running service. Missing observations lead to `insufficient_evidence`.

## 7. Parse and route

```text
product_id  openssh       version   9.8p1
intent      version_inventory       language  en
```

- **Default** — the [parser](../src/rag/retrieval/parser.py) extracts the target and filters. [Rules](../src/rag/generation/scope.py) reject product-only requests and ask for clarification when several releases are named.
- **Optional** — `RAG_SCOPE_MODEL=shared` sends the question and reduced inventory to the generation provider. Instructions and examples ask the LLM for one action. Code still verifies the target.

The first [routing check](../evaluation/notebooks/embedding/full-validation.ipynb) passed 510/680 cases. All 170 misses involved `OpenSSH/9.8p1`, `OpenSSH_9.8p1` or Vietnamese `OpenSSH bản 9.8p1` and their equivalents across six products.

## 8. Retrieve by question type

| Request | [Retrieval path](../src/rag/retrieval/retriever.py) | Why |
| --- | --- | --- |
| Release or resolved device | Hybrid top 20, then check all eligible records | A release can have more than 20 matches. |
| One CVE | Exact local lookup, plus a version check if supplied | The identifier is already known. |
| Topic benchmark | BM25 and dense search | The question can describe a symptom without an ID. |

**Design** — Reciprocal Rank Fusion adds `1 / (60 + rank)` from each list. It combines positions because BM25 scores and cosine similarities have different scales. At K=20 each branch can supply up to 60 candidates. The API accepts K from 1 to 20. K=50 is an offline diagnostic. The topic benchmark bypasses the stricter `/ask` scope rules.

## 9. Check version rules

**Example** — the shortlist found 20 of 32 expected IDs. [VersionMatcher](../src/data_pipeline/versioning.py) checked all 35 OpenSSH records and recovered 12 more. It supports exact releases, inclusive and exclusive bounds, and the OpenSSH update suffix `p1`.

**Known conflict with the vendor** — the archived NVD query included `CVE-2024-6387` for 9.8p1. The [OpenSSH 9.8 release notes](https://www.openssh.org/txt/release-9.8) place the affected range through 9.7p1 and document the fix in 9.8. An exact score against the same NVD query cannot detect that error.

**RouterOS** — [six release queries](../evaluation/notebooks/embedding/routeros-review.ipynb) returned 126 CVE and release pairs. The matcher confirmed 74 version matches and kept 52 with unresolved conditions in a separate review list.

## 10. Rerank the results

**Use** `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1` to score each question and passage together. In the topic benchmark it reranks candidates. In the application it changes the order of verified records, leaving membership unchanged.

**Measured** — on 120 bilingual questions, hybrid search placed the right document first 86 times before reranking and 104 times afterwards. Dense search with the same reranker scored 103/120. A difference of one answer is too small to support a general preference.

## 11. Generate and check citations

- **Release list** — the [renderer](../src/rag/generation/structured_version_answer.py) writes every match and URL. The LLM can add one short summary. The starter provider is Groq with `openai/gpt-oss-120b`. The 6,000-character summary budget never cuts the returned list.
- **Single CVE** — the [prompt](../src/rag/generation/prompts.json) contains the original question and labeled evidence. The LLM returns `verdict`, `answer`, `asserted_cves` and `affected_cves`. The [validator](../src/rag/generation/answers.py) rejects unsupported IDs, mismatched labels and unverified URLs.

**Example** — two lines from the saved answer. The count measures matches in the snapshot.

```text
The indexed version rules match 32 CVEs for openssh 9.8p1. Device configuration and package patches still require verification.
[S1] CVE-2025-26465 | MEDIUM | 2025-02-18 | https://nvd.nist.gov/vuln/detail/CVE-2025-26465
```

[Qwen3.5-2B](../evaluation/notebooks/embedding/e5-generation.ipynb) writes the entire answer in a separate experiment. The [SFT adapter](../data/nt539/end_to_end/qwen35/build_qwen35.py) learned from 144 examples. [GRPO](../data/nt539/end_to_end/qwen35/adapt.py) continued updating LoRA weights by comparing four replies per training prompt. The [reward](../training/p0_reward.py) favors correct verdicts, complete unordered sets and valid citations. Missing and unsupported IDs reduce it.

The four conditions use the same 282 inputs. A RAG stop counts as a scope decision. Inspect positive questions separately to see how much of the verified list the model preserved.

## 12. Return the answer

[FastAPI](../src/api/main.py) accepts `POST /ask` and exposes `GET /health`. Check `status` first, then `affected_cves`, `citations` and `unverified_cve_candidates`. A failed model request can return HTTP 502.

```json
{"question": "Which published vulnerabilities affect OpenSSH 9.8p1?"}
```

The saved response has `status = answered`, 32 linked matches and no pending conditions. The returned list can be longer than the search shortlist.

## 13. What still needs checking

- Confirm disputed releases against vendor advisories and distribution patch histories. Keep conditional matches separate until inventory supplies the missing attributes.
- Repeat the comparison on new user-written questions. Translations, templates and release queries reused from ingestion are correlated.
- Compare with Greenbone when a real scan and a matching inventory snapshot are available.

See the [evaluation guide](evaluation.md) for the dataset, scoring rules and commands.
