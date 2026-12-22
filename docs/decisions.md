# Index and evidence decisions

These decisions apply to the six-product English and Vietnamese study. The [evaluation guide](evaluation.md#bilingual-embedding-and-routeros-study) lists the input snapshot, commands and source revisions.

## Use multilingual E5-base with a 256-token budget

Choose the encoder using exact answer sets and citation coverage on Dev, then use first-place document ranking to break ties. The application tied at 88/96 exact answers and 724/770 correctly cited occurrences for all three profiles. E5-base ranked an expected document first on 31/36 Dev questions, compared with 30 for BGE-M3 and 29 for MiniLM.

Within each encoder, [notebook 02](../evaluation/notebooks/embedding/embedding-search.ipynb) selects the hybrid plus reranker budget by Dev Hit@1, MRR@5, Recall@5 and then fewer tokens. At 128, 256, 384 and 512 tokens E5-base achieved 29, 31, 30 and 30 correct first results respectively. The [E5 model card](https://huggingface.co/intfloat/multilingual-e5-base) specifies the query and passage prefixes. The 256-token limit includes the prefix, repeated header and special tokens. All nine configurations preserved the overview text and source links in [notebook 01](../evaluation/notebooks/embedding/embedding-chunks.ipynb).

The archived 349 records yielded 1,942 E5-base chunks. Reprocessing the raw pages moved a calendar boundary for CVE-2021-3014 into conditional evidence. The application index has 394 overview chunks and 1,547 applicability chunks. Its 768-dimensional vectors use 5.69 MiB as raw float32 arrays. MiniLM uses 3.22 MiB and BGE-M3 uses 7.45 MiB. These sizes exclude model weights, payloads and index overhead.

## Rerank for document search and verify the whole release list

At a fixed depth of 20, BM25 and hybrid search each ranked the expected advisory first for 62/84 Test questions with E5-base chunk boundaries. Dense search achieved 54/84. Hybrid search followed by a cross-encoder achieved 73/84. BGE-M3 with reranking achieved 72/84 and led on Recall@5 with 98.21%, compared with 96.43% for E5-base. The gap in first-place hits is a single Vietnamese question. There are only 42 paired Test topics. The preferred profile depends on whether the user wants the top document or a wider set of candidates.

For a complete release list, inspect all eligible structured records. In [notebook 04](../evaluation/notebooks/embedding/embedding-application.ipynb) the best initial shortlist, from E5-base, recovered 810/1,636 required occurrences. All three full matchers recovered 1,550/1,636 with valid source links and agreed on 166/186 exact answers against the archived labels. The first-place advantage did not increase final answer accuracy. These structured results do not measure free-form LLM generation.

## Separate RouterOS conditions from version matches

A release query can return an advisory that also requires a specific software edition, update, date or environment. Preserve these branches and their citations for review. Never infer an edition from a release number. Only a compatible explicit edition can resolve an edition-only branch in a direct software question. A device question still requires evidence about that device.

[Notebook 03](../evaluation/notebooks/embedding/routeros-review.ipynb) compares six release queries with 87 archived RouterOS records. Before reprocessing, 74/126 pairs matched and 52 were missing. After reprocessing, 74 matched and 52 were listed for review. There were no additional IDs outside these reference sets. These reference sets measure NVD query membership. Verifying exposure on a real device requires independent configuration and patch evidence.
