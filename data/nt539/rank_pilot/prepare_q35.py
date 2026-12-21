"""Build a second private Kaggle notebook using the shared training and scoring loop."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
output = ROOT / "artifacts/nt539-public/q35-kernel"
output.mkdir(exist_ok=True, parents=True)
metadata = json.loads((HERE.parent/"p0/kaggle/kernel-metadata.json").read_bytes())
metadata.update(id="sukemcute/netvuln-nt539-qwen35-2b-20261221", title="NetVuln NT539 Qwen35 2B 20261221",
                kernel_sources=[], kernel_type="notebook", code_file="qwen35.ipynb")
source = (HERE/"sweep.py").read_text(encoding="utf8")
reward = (ROOT/"training/p0_reward.py").read_text(encoding="utf8")
source = source.split("# Rank selection")[0].replace("# INSERT_P0_REWARD", reward)
source = source.replace('subprocess.run([sys.executable', 'subprocess.run([sys.executable, "-m", "pip", "uninstall", "-y", "torchao"], check=True)\nsubprocess.run([sys.executable', 1)
source = source.replace("transformers==4.57.6", "transformers==5.5.3").replace("peft==0.17.1", "peft==0.19.1")
source = source[:source.index('MODEL = "Qwen')] + '''MODEL = "Qwen/Qwen3.5-2B"
REV = "15852e8c16360a2fea060d615a32b45270f8a8fc"
PARENT = None
''' + source[source.index("HASHES ="):]
source = source[:source.index("parent = next(")] + source[source.index("set_seed(SEED)"):]
source = source.replace('add_generation_prompt=True)', 'add_generation_prompt=True, enable_thinking=False, return_dict=False)')
source = source[:source.index("base = AutoModel")] + '''
from transformers import Qwen3_5ForConditionalGeneration, Qwen3_5ForCausalLM
full = Qwen3_5ForConditionalGeneration.from_pretrained(MODEL, revision=REV, dtype=torch.float32,
                                                       device_map={"": 0}, attn_implementation="sdpa")
with torch.device("meta"):
    base = Qwen3_5ForCausalLM(full.config.text_config)
base.model = full.model.language_model
base.lm_head = full.lm_head
base.generation_config = full.generation_config
del full
assert not any(p.is_meta for p in base.parameters())
print("Loaded text model", flush=True)
''' + source[source.index("run = dict(model="):]
source = source.replace("model = None\nfor rank in (4, 8, 16):", "model = base\nevaluate('base')\nmodel = None\nfor rank in (8,):")
source = source.replace('["q_proj", "v_proj"]', '["q_proj", "v_proj", "in_proj_qkv"]')
source = source.replace("working/ranks", "working/q35")
source = source.replace("Train rank-specific deltas over a frozen, merged parent.", "Evaluate Qwen3.5 base and an independent rank-8 adapter.")
# The T4 FP16 pilot failed the finite-gradient check. Keep this check enabled.
source = source.replace('torch.amp.GradScaler("cuda", init_scale=16)', 'torch.amp.GradScaler("cuda", enabled=False)')
source = source.replace('losses.append(total)', 'losses.append(total)\n        print("Training r8 update",len(losses),total,flush=True)')
compile(source, "run.py", "exec")


def notebook(title, script):
    cells = [dict(cell_type="markdown", id="intro", metadata={}, source=["# "+title+"\n",
             "This pilot uses the 144 varied training prompts and the 48 development questions. No final test examples are used."])]
    splits = [0, script.index("# INSERT_P0_REWARD") if "# INSERT_P0_REWARD" in script else script.index("MODEL = "), script.index("train, dev = read("), len(script)]
    for i, (a,b) in enumerate(zip(splits, splits[1:])):
        cells.append(dict(cell_type="code", id=f"stage-{i}", execution_count=None, metadata={}, outputs=[],
                          source=script[a:b].splitlines(True)))
    doc = dict(nbformat=4, nbformat_minor=5, metadata={"kernelspec":{"display_name":"Python 3","language":"python","name":"python3"}}, cells=cells)
    return (json.dumps(doc, indent=1)+"\n").encode()


q35 = notebook("Qwen3.5-2B generation and LoRA r=8", source)
(output/"qwen35.ipynb").write_bytes(q35)
(HERE/"qwen35.ipynb").write_bytes(q35)
rank_source = (HERE/"sweep.py").read_text(encoding="utf8").replace("# INSERT_P0_REWARD", reward)
(HERE/"qwen25.ipynb").write_bytes(notebook("Qwen2.5-1.5B rank comparison and GRPO", rank_source))
(output/"kernel-metadata.json").write_bytes((json.dumps(metadata, indent=2)+"\n").encode())
print(output)
