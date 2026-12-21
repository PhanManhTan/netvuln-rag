"""Build private Kaggle jobs that load one public model each."""

import ast
import json
from pathlib import Path

import nbformat


def snippets(path, wanted):
    source = path.read_text(encoding='utf-8')
    names = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef):
            names[node.name] = node
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            names[node.targets[0].id] = node
    return '\n\n\n'.join(ast.get_source_segment(source, names[key]) for key in wanted)


def build():
    workspace = Path(__file__).resolve().parents[3]
    base = Path(__file__).resolve().parent
    sources = workspace / 'evaluation/benchmarks'
    output = workspace / 'artifacts/kaggle/small-llm-launch'
    spec_list = json.loads((base / 'models.json').read_bytes())
    preamble = '''from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
'''
    rubric = snippets(sources / 'scanner_scope.py', ['CVE', 'SYSTEM', 'write_json', '_scope', '_prompt', '_prediction', '_score'])
    rubric += '\n\n' + snippets(sources / 'greenbone_report.py', ['_metrics'])
    workload = (base / 'benchmark_cell.py').read_text(encoding='utf-8')
    for spec in spec_list:
        folder = output / spec['id']
        folder.mkdir(parents=True, exist_ok=True)
        code = f'{preamble}\nSPEC = {spec!r}\n\n{rubric}'
        compile(code, 'scope', 'exec')
        compile(workload, 'benchmark', 'exec')
        notebook = nbformat.v4.new_notebook(cells=[
            nbformat.v4.new_markdown_cell(f"# NetVuln generation · {spec['repo']}\n\n"
                'Một model, 47 câu hỏi tiếng Việt, cùng inventory và evidence đã chốt. Lượt chạy dùng chế độ non-thinking.'),
            nbformat.v4.new_code_cell('%pip install -q "transformers==5.27.1" "accelerate>=1.3,<2" "sentencepiece>=0.2,<1"'),
            nbformat.v4.new_code_cell(code, id='scope'),
            nbformat.v4.new_code_cell(workload, id='benchmark'),
        ], metadata={'kernelspec': {'display_name': 'Python 3', 'language': 'python', 'name': 'python3'}})
        nbformat.validate(notebook)
        nbformat.write(notebook, folder / 'benchmark.ipynb')
        metadata = {'id': f'sukemcute/netvuln-gen-{spec["id"]}', 'title': f'NetVuln Gen {spec["id"]}', 'code_file': 'benchmark.ipynb',
                    'language': 'python', 'kernel_type': 'notebook', 'is_private': True, 'enable_gpu': True,
                    'enable_internet': True, 'kernel_sources': ['sukemcute/netvuln-shared-cve-scope'],
                    'dataset_sources': [], 'competition_sources': [], 'model_sources': []}
        (folder / 'kernel-metadata.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
    print(output)


if __name__ == '__main__':
    build()
