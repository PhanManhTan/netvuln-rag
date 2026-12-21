import os
from statistics import median
from time import perf_counter

os.environ['HF_HUB_DISABLE_IMPLICIT_TOKEN'] = '1'

import torch
import transformers
from huggingface_hub import snapshot_download
from transformers import AutoModelForCausalLM, AutoModelForImageTextToText, AutoTokenizer


OUT = Path('/kaggle/working/small-llm-eval')
OUT.mkdir(parents=True, exist_ok=True)
roots = sorted(Path('/kaggle/input').rglob('cohort.json'))
assert len(roots) == 1, f'Attach the frozen shared-scope output: {roots}'
cohort = json.loads(roots[0].read_bytes())
cohort_digest = sha256(json.dumps(cohort, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
assert cohort_digest == '3eabdc9f6e53d08bfa5a71644626ac03eeb9f86f72a6d47a895555084e0bf50c'
assert cohort['inventory_origin'] == 'mock'
assert torch.cuda.is_available(), 'Select a GPU accelerator.'

torch.manual_seed(539)
checkpoint = snapshot_download(SPEC['repo'], revision=SPEC['revision'], token=False,
                               allow_patterns=['*.json', '*.safetensors', '*.model', 'vocab.txt', 'merges.txt', '*.jinja'],
                               ignore_patterns=['onnx/*', 'openvino/*', 'metal/*'])
tokenizer = AutoTokenizer.from_pretrained(checkpoint, local_files_only=True, padding_side='left')
if tokenizer.pad_token_id is None:
    tokenizer.pad_token_id = tokenizer.eos_token_id
loader = AutoModelForImageTextToText if SPEC['loader'] == 'multimodal' else AutoModelForCausalLM
model = loader.from_pretrained(checkpoint, dtype=torch.float16, local_files_only=True, use_safetensors=True,
                               device_map={'': 0}, attn_implementation='sdpa').eval()
print('Loaded', SPEC['repo'], 'on', torch.cuda.get_device_name(0), flush=True)

switch = {'enable_thinking': False} if SPEC['thinking'] == 'disabled_by_template' else {}
max_new_tokens, batch_size = 512, 4
questions = cohort['questions']
inputs = [(SYSTEM, _prompt(cohort, question, True)) for question in questions]
prompt_digest = sha256(json.dumps(inputs, ensure_ascii=False).encode()).hexdigest()
stop = model.generation_config.eos_token_id
stop_ids = set(stop if isinstance(stop, list) else [stop])
thinking = re.compile(r'<\s*/?\s*think\b|<\|(?:analysis|reasoning)\|>', re.IGNORECASE)


def prompt_text(system, user):
    messages = [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]
    return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True, **switch)


def completion_tokens(ids):
    for index, token in enumerate(ids):
        if token in stop_ids:
            return ids[:index + 1], False
    return ids, len(ids) == max_new_tokens


all_rows = []
batch_times = []
torch.cuda.reset_peak_memory_stats(0)
with (OUT / 'predictions.jsonl').open('w', encoding='utf-8') as stream, torch.inference_mode():
    for start in range(0, len(questions), batch_size):
        prompts = [prompt_text(*pair) for pair in inputs[start:start + batch_size]]
        batch = tokenizer(prompts, add_special_tokens=False, padding=True, return_tensors='pt').to(model.device)
        torch.cuda.synchronize()
        before = perf_counter()
        generations = model.generate(**batch, do_sample=False, repetition_penalty=1.0, max_new_tokens=max_new_tokens,
                                     pad_token_id=tokenizer.pad_token_id, eos_token_id=stop, use_cache=True)
        torch.cuda.synchronize()
        elapsed = perf_counter() - before
        batch_times.append(elapsed)
        suffixes = generations[:, batch.input_ids.shape[-1]:].tolist()
        for offset, suffix in enumerate(suffixes):
            generated, clipped = completion_tokens(suffix)
            answer = tokenizer.decode(generated, skip_special_tokens=True).strip()
            raw = tokenizer.decode(generated, skip_special_tokens=False)
            thinking_trace = bool(thinking.search(raw))
            row = {'id': questions[start + offset]['id'], 'answer': '' if thinking_trace else answer, 'findings': [], 'unknown': [],
                   'status': 'thinking_output' if thinking_trace else 'ok', 'thinking_marker': thinking_trace,
                   'clipped': clipped, 'generated_tokens': len(generated),
                   'input_tokens': int(batch.attention_mask[offset].sum())}
            if not thinking_trace:
                try:
                    row.update(_prediction(answer))
                except (ValueError, KeyError, TypeError, RecursionError):
                    row['status'] = 'invalid_output'
            all_rows.append(row)
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
        stream.flush()
        print(f'{SPEC["id"]} {len(all_rows)}/{len(questions)}', flush=True)

result = {'model': SPEC, 'cohort_sha256': cohort_digest, 'prompt_sha256': prompt_digest, 'thinking_enabled': False,
          'transformers': transformers.__version__, 'dtype': 'fp16', 'gpu': torch.cuda.get_device_name(0),
          'parameters': sum(parameter.numel() for parameter in model.parameters()), 'batch_size': batch_size,
          'max_new_tokens': max_new_tokens, 'peak_allocated_vram_gib': torch.cuda.max_memory_allocated(0) / 2**30,
          'mean_seconds_per_question_batched': sum(batch_times) / len(all_rows),
          'median_generated_tokens': median(row['generated_tokens'] for row in all_rows),
          'thinking_outputs': sum(row['thinking_marker'] for row in all_rows),
          'clipped_outputs': sum(row['clipped'] for row in all_rows), 'scores': _score(cohort, all_rows)}
write_json(OUT / 'result.json', result)
print(json.dumps({**result, 'scores': result['scores']['all']}, indent=2), flush=True)
