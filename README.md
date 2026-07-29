# Automated Software Vulnerability Detection using LLMs — Working App

A runnable local reproduction of the pipeline described in the NTCC final report
*"Automated Software Vulnerability Detection Using Large Language Models: An
AI-Driven Approach"* (Ishika Pandey).

The report itself contains no runnable code listings — it describes a **hybrid
CWE-routing framework**. This app implements that framework as a working local
website.

## What it does

```
BigVul code function
   → CWE Router            (predicts one of 5 target CWEs + confidence)
   → confidence-gated routing (Chapter 10.5):
        CWE-119/125/190 & conf ≥ 0.70  → "CodeBERT" syntactic detector
        else / CWE-476/416             → "GPT chain-of-thought" detector
   → vulnerable / clean prediction
   → live F1 / precision / recall / router-accuracy dashboard
```

The **5 target CWE categories** (from Chapter 4.3):
CWE-119 Buffer Overflow · CWE-125 Out-of-Bounds Read · CWE-190 Integer Overflow ·
CWE-476 NULL Pointer Dereference · CWE-416 Use After Free.

## Run it

```bash
cd vuln-detector-app
python3 app.py
```

Then open **http://localhost:8000** (set `PORT=8011 python3 app.py` to change port).

No pip install, no API key, no GPU — pure Python standard library.

## Two data sources

- **Run detection (curated set)** — default. 24 labelled C/C++ functions covering all
  5 CWEs, straight from `data/bigvul_samples.json`. Cleanly demonstrates the full
  routing pipeline; scores near the report's numbers.
- **Load live BigVul** — automatically fetches real functions from the BigVul
  benchmark on the Hugging Face Hub. This is the actual dataset the report used.

You can also paste any C/C++ function into the box and classify it live.

## Honest note on the models

The report's headline **F1 = 0.783** comes from a *fine-tuned CodeBERT* plus
*GPT chain-of-thought via the OpenAI API* — weights and an API key that are not in
the PDF. This app replaces those two model calls with **transparent rule engines**
that follow the exact routing logic and per-CWE strengths the report documents
(CodeBERT strong on syntactic buffer/bounds bugs; GPT-CoT strong on semantic
null-pointer / use-after-free reasoning). So on the curated target-CWE set the
pipeline behaves as described; on *raw* full-size BigVul functions a heuristic
engine will score well below a trained model — which is expected and stated in the UI.

To make it match the paper exactly, swap `codebert_detect()` for a fine-tuned
`microsoft/codebert-base` checkpoint and `gpt_cot_detect()` for an OpenAI call.

## Files

| File | Purpose |
|------|---------|
| `app.py` | HTTP server, BigVul fetcher, CWE router, hybrid detector, metrics |
| `index.html` | Single-page UI (dashboard + results table + ad-hoc classifier) |
| `data/bigvul_samples.json` | Curated CWE-labelled BigVul-style functions (offline fallback) |
