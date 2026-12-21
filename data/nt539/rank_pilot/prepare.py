"""Bundle the exact checked-in P0 reward and experiment into a private Kaggle script."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
output = ROOT / "artifacts/nt539-public/rank-kernel"
output.mkdir(exist_ok=True, parents=True)
metadata = json.loads((HERE.parent/"p0/kaggle/kernel-metadata.json").read_bytes())
metadata.update(id="sukemcute/netvuln-nt539-rank-pilot-20261221", title="NetVuln NT539 rank pilot 20261221")
source = (HERE/"sweep.py").read_text(encoding="utf8")
reward = (ROOT/"training/p0_reward.py").read_text(encoding="utf8")
assert source.count("# INSERT_P0_REWARD") == 1 and metadata["is_private"]
script = source.replace("# INSERT_P0_REWARD", reward)
compile(script, "run.py", "exec")
(output/"run.py").write_bytes(script.encode())
(output/"kernel-metadata.json").write_bytes((json.dumps(metadata, indent=2)+"\n").encode())
print(output)
