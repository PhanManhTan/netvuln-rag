# Shared evaluation code

This folder holds the parts of the first experiments that the current evaluation still uses. `python scripts/fetch_data.py` restores its data files.

| File | Used for |
| --- | --- |
| [end_to_end/retrieve.py](end_to_end/retrieve.py) | Builds the simulated device inventory for a question |
| [end_to_end/score.py](end_to_end/score.py) | Reads a model reply and scores its verdict, CVE IDs and links |
| [end_to_end/qwen35/load_adapter.py](end_to_end/qwen35/load_adapter.py) | Loads Qwen3.5-2B with an SFT adapter |
| `end_to_end/frozen-input.zip` | List of 450,599 known CVE IDs, used to count IDs that do not exist |

To run the evaluation, follow the [README](../../README.md#4-run-the-evaluation).
