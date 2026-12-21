"""Build the Qwen3.5 variant from the shared benchmark prompts, scorer and router."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE.parent
ROOT = APP.parents[2]
OUT = ROOT/"artifacts/nt539-public/q35-shared-kernel"
OUT.mkdir(exist_ok=True,parents=True)
metadata = json.loads((APP/"kernel-metadata.json").read_bytes())
metadata.update(code_file="nt539_qwen35.ipynb",
                dataset_sources=["sukemcute/netvuln-nt539-eval-input-20261221","sukemcute/netvuln-nt539-p0-cases-20261221"],
                kernel_sources=["sukemcute/netvuln-nt539-qwen35-2b-20261221"])
assert metadata["is_private"]
template = json.loads((APP/"nt539_evaluation.ipynb").read_bytes())
template["cells"] = [cell for cell in template["cells"] if cell["id"]!="saved-results"]
cells = {cell["id"]:cell for cell in template["cells"]}


def change(name, text):
    cells[name]["source"] = text.splitlines(True)


def original(name):
    return "".join(cells[name]["source"])


change("overview", """# NT539 | Qwen3.5-2B shared-model comparison

Run all cells on a Kaggle T4. The same Qwen3.5-2B text model routes the 39 synthetic application questions and generates the answers. Reasoning mode is disabled. The original release, inventory, prompt and scoring definitions are retained.

Compare LLM alone, RAG with the base model, RAG with the saved 144-example rank-8 SFT adapter, and RAG after a short GRPO continuation. Only the training split supplies rewards. Application labels are read during scoring. Greenbone remains deferred.""")
change("setup",original("setup").replace('pip("install","-q","transformers==4.57.6","peft==0.17.1"',
       'pip("uninstall","-y","torchao")\npip("install","-q","transformers==5.5.3","peft==0.19.1"'))
change("retrieve",original("retrieve").replace("return_dict=False","enable_thinking=False,return_dict=False"))
change("arms","""## 2. Generate and compare four conditions

Use greedy generation with up to 1,600 output tokens per application question. Both base runs finish before the saved SFT adapter is activated. The GRPO stage samples four completions per training prompt, skips clipped or constant-reward groups, and saves the adapted weights. The 96 earlier diagnostic questions are disabled by default.""")
source = (APP/"generate.py").read_text()
source = source[:source.index('MODEL=')] + '''from transformers import Qwen3_5ForConditionalGeneration, Qwen3_5ForCausalLM
from adapt import continue_grpo
MODEL="Qwen/Qwen3.5-2B"
REV="15852e8c16360a2fea060d615a32b45270f8a8fc"
SFT="d4feec02c36343890850ed47c3e80f02b8f202f3ed4f17f0dab3b1804e040561"
''' + source[source.index('set_seed(539)'):]
source = source[:source.index("parent=next(")] + '''adapter=next(p for p in INPUT.rglob("adapter_model.safetensors") if sha(p)==SFT)
assert sha(adapter.with_name("adapter_config.json"))=="111eca91a8f61ecd0506b9f6e798a69b2d0f3b65d5d3d3c4810f15fef2433f37"
training=next(p for p in INPUT.rglob("varied.jsonl") if "nt539-p0-cases" in str(p))
tokenizer=AutoTokenizer.from_pretrained(MODEL,revision=REV)
full=Qwen3_5ForConditionalGeneration.from_pretrained(MODEL,revision=REV,dtype=torch.float32,
                                                   device_map={"":0},attn_implementation="sdpa")
with torch.device("meta"):
    model=Qwen3_5ForCausalLM(full.config.text_config)
model.model=full.model.language_model
model.lm_head=full.lm_head
model.generation_config=full.generation_config
del full
model.eval()
assert not any(p.is_meta for p in model.parameters())
print("Loaded text model",MODEL,flush=True)
''' + source[source.index("pad,eos="):]
source = source.replace("add_generation_prompt=True,tokenize=True)", "add_generation_prompt=True,tokenize=True,enable_thinking=False,return_dict=False)")
source = source[:source.index("base=PeftModel.from_pretrained")] + '''model=PeftModel.from_pretrained(model,str(adapter.parent),is_trainable=True)
evaluate("rag_sft")
updates=continue_grpo(model,tokenizer,training,OUT)
evaluate("rag_sft_grpo")
run=dict(model=MODEL,revision=REV,seed=539,gpu=torch.cuda.get_device_name(),router=MODEL,shared_base=True,
         application_only=application_only,top_k=20,thinking=False,dtype="float32",updates=updates,
         adapters={"r8":SFT,"grpo":sha(OUT/"grpo/adapter_model.safetensors")})
(OUT/"run.json").write_text(json.dumps(run,indent=2)+"\\n")
'''
change("generate","%%writefile /kaggle/temp/generate.py\n"+source)
for key, file in [("p0_reward",ROOT/"training/p0_reward.py"),("adapt",HERE/"adapt.py")]:
    template["cells"].insert(template["cells"].index(cells["generate"]),dict(cell_type="code",id=key,metadata={},
        execution_count=None,outputs=[],source=("%%writefile /kaggle/temp/"+key+".py\n"+file.read_text()).splitlines(True)))
for cell in template["cells"]:
    if cell["cell_type"]=="code":
        code="".join(cell["source"])
        compile(code.split("\n",1)[1] if code.startswith("%%") else code,cell["id"],"exec")
assert "Qwen2.5" not in json.dumps(template)
summary = HERE / "results/table.md"
if summary.is_file():
    template["cells"].append(dict(cell_type="markdown", id="saved-results", metadata={},
        source=summary.read_text(encoding="utf-8").splitlines(True)))
for folder in [HERE,OUT]:
    (folder/metadata["code_file"]).write_bytes((json.dumps(template,indent=1)+"\n").encode())
    (folder/"kernel-metadata.json").write_bytes((json.dumps(metadata,indent=2)+"\n").encode())
print(OUT)
