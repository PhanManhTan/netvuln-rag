---
base_model: Qwen/Qwen3.5-2B
library_name: peft
language:
  - en
tags:
  - lora
  - text-generation
  - retrieval-augmented-generation
---

# NT539 | Qwen3.5-2B for cited answers

This research checkpoint contains a rank-8 **LoRA adapter** for the text backbone of Qwen3.5-2B. It takes an English question and supplied evidence. A separate retrieval pipeline checks the release, builds the evidence list and maps source labels to URLs. Always validate identifiers and source bindings before displaying a result. A version match alone cannot establish exposure or patch status.

The root adapter received 18 supervised updates on 144 synthetic training examples. Its 1,597,440 trainable parameters cover the query and value projections and the combined QKV projection. In a 48-question development probe it produced valid JSON 47 times. All 47 used the insufficient-evidence verdict, including on answerable questions. Treat the checkpoint as experimental. It can omit items, miscite sources or abstain incorrectly.

## Load the adapter

Use the included text-only loader with PyTorch, Transformers 5.5.3, PEFT 0.19.1, Accelerate and Hugging Face Hub. The loader downloads the pinned original model and attaches the adapter to its language model. The adapter requires the base weights. No training data, inventory or credentials are bundled.

```python
from load_adapter import load_adapter, answer

tokenizer, model = load_adapter()
messages = [
    {"role": "system", "content": "Use only supplied evidence. Return JSON with verdict, answer (string), asserted_cves and affected_cves (arrays of strings). Cite each ID with its source label. Abstain when evidence is missing."},
    {"role": "user", "content": "Which published issues apply to this release? No version or evidence is available."},
]
print(answer(tokenizer, model, messages))
```

For offline adapter files, pass the path to the repository snapshot as `repo`. For reproducibility, pass a Hub commit as `revision`. The base revision is `15852e8c16360a2fea060d615a32b45270f8a8fc`. Evaluation uses FP32, greedy decoding, thinking disabled and a cap of 1,600 new tokens. The router uses the original base without answer adapters.

## Scope of the end-to-end experiment

The 39 English development questions cover three releases and synthetic inventory controls. These application prompts supply the complete, verified ID list and source labels. The 587 required occurrences cover 77 distinct IDs in nine distinct reference sets. This is a test of faithful reporting after retrieval. The earlier 48-case probe required the model to reason over mixed evidence and decide which claims were supported. The two tasks have different inputs and should be reported separately.

Both answer adapters omitted 12 required ID occurrences across two BIND questions. They produced identical greedy responses despite different weights. Verify the entire set and its source bindings against the backend before using the output. The original SFT adapter remains the default.
