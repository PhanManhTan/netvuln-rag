"""A short Qwen3.5 GRPO continuation using only the existing 144 training prompts."""
from collections import Counter
from hashlib import sha256
import json
import math

import torch
from transformers import set_seed
from p0_reward import score, facts


def continue_grpo(model, tokenizer, source, out):
    data = source.read_bytes()
    assert sha256(data).hexdigest() == "44adee4aff88d2d639dad065b3939027a0c0ed7382a8b63f2b78612e75d655d9"
    examples = list(map(json.loads, data.splitlines()))
    assert len(examples) == 144
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant":False})
    params = [p for p in model.parameters() if p.requires_grad]
    assert sum(p.numel() for p in params) == 1597440
    optimizer = torch.optim.AdamW(params, lr=5e-6)
    counts = Counter()
    groups = []
    eos = tokenizer.eos_token_id
    for row in examples:
        kind = row["metadata"]["kind"]
        if counts[kind] == 2:
            continue
        counts[kind] += 1
        set_seed(539+len(groups))
        prompt = tokenizer.apply_chat_template(row["messages"][:2], tokenize=True, add_generation_prompt=True,
                                               enable_thinking=False, return_dict=False)
        batch = torch.tensor([prompt]*4, device="cuda")
        model.eval()
        with torch.no_grad():
            tokens = model.generate(input_ids=batch, attention_mask=torch.ones_like(batch), do_sample=True,
                                    max_new_tokens=480, temperature=1., top_k=0, top_p=1., use_cache=True,
                                    pad_token_id=tokenizer.pad_token_id, eos_token_id=eos)
        tails = [t[:t.index(eos)+1] if eos in t else t for t in tokens[:,len(prompt):].tolist()]
        texts = tokenizer.batch_decode(tails, skip_special_tokens=True)
        target = json.loads(row["messages"][-1]["content"])
        values = [score(text,target["affected_cves"],target["asserted_cves"],row["metadata"]["evidence_map"],
                        facts(row))["reward"] for text in texts]
        rewards = torch.tensor(values,device="cuda")
        record = dict(id=row["id"],texts=texts,rewards=values,clipped=sum(eos not in t for t in tails))
        if not record["clipped"] and rewards.std(unbiased=False) > 1e-5:
            weights = (rewards-rewards.mean())/(rewards.std(unbiased=False)+1e-6)
            model.train()
            optimizer.zero_grad(set_to_none=True)
            for tail, weight in zip(tails,weights):
                ids = torch.tensor([prompt+tail],device="cuda")
                hidden = model.base_model.model.model(input_ids=ids,use_cache=False).last_hidden_state
                logits = model.get_output_embeddings()(hidden[0,len(prompt)-1:-1])
                loss = torch.nn.functional.cross_entropy(logits.float(),ids[0,len(prompt):])
                (weight*loss/4).backward()
                del ids,hidden,logits,loss
            norm = float(torch.nn.utils.clip_grad_norm_(params,1.))
            assert math.isfinite(norm)
            optimizer.step()
            record["grad_norm"] = norm
        groups.append(record)
        (out/"groups.json").write_text(json.dumps(groups,indent=2)+"\n")
        print("GRPO",len(groups),record.get("grad_norm"),flush=True)
    assert len(groups)==16 and set(counts.values())=={2}
    model.gradient_checkpointing_disable()
    model.eval()
    model.save_pretrained(out/"grpo",safe_serialization=True)
    return sum("grad_norm" in item for item in groups)
