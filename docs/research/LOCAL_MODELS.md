# WCOS local models, runtimes, hardware tiers, installer consent and assistant interface
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Status:** research file, prepared 15 Dec 2026 (America/Toronto). **Scope:** optional, off-by-default AI memory and a local assistant model for WCOS; part 1 models, part 2 runtimes, part 3 hardware tiers for the installer check, part 4 install-time consent, section 5 the built-in assistant interface.
**Conventions:** claims carry a source tag like [S1] that points to the numbered list at the end. "Guess" and "judgement" mark my own estimates. "Gap" marks something I looked for and did not find. Clean-room rules apply: ideas and facts only, no copied designs or text beyond short quoted labels. Team names only.


## Executive summary

1. **Licences narrow the field before quality does.** Of 34 model entries, **23 are Allowed** (MIT or Apache-2.0), **9 need Coordinator OK** (three Llama 3.x, five Gemma 2/3 and LFM2) and **2 I recommend denying** (Qwen2.5-3B and Ministral-8B-2410, both research-only). Gemma 4 is Apache-2.0 while Gemma 2 and 3 are not [S2][S3]. Details: Part 1.2.
2. **Picks (my judgement from sourced numbers):** 1–2B: **Qwen3-1.7B** (1.11 GB file); 3–4B: **Granite-4.0-micro** (2.10 GB; alternates Qwen3-4B, SmolLM3-3B, Gemma 4 E2B); 7–9B: **Qwen3-8B or Qwen3.5-9B** (5.0–5.7 GB), with the Granite MoE as the faster alternative (Part 1.5).
3. **The same model runs about 5× slower on weak hardware.** 3–4B models wrote 20–27 tokens/s on a fast-memory modern laptop but only 3–6 on a 2018-era dual-core laptop and on a Pi 5; 7–9B models were 4–11 tokens/s [S4][S5][S6][S7]. So the installer must **measure speed**, not only read RAM. Long notes are the slow part: prompt reading took 5–41 s before the first word on the old laptop [S4].
4. **Runtime: llama.cpp** (MIT, CPU plus Vulkan, SYCL, HIP and OpenVINO backends, GGUF files, already packaged in Debian and Ubuntu) [S8][S9][S10]. ONNX Runtime GenAI, ExecuTorch, MLC LLM and candle are permissively licensed but need per-model conversion or lack Vulkan; OpenVINO lists only Intel CPUs [S11]. Open to-dos: licences of the Vulkan backend's build dependencies, and release asset sizes (Part 2).
5. **iGPUs help prompt reading more than writing.** On one Intel laptop SYCL read prompts 21× faster than the CPU but Vulkan was slower than the CPU at generation [S12]. Treat the iGPU as an optional speed-up, probed at install time.
6. **Hardware tiers (all boundaries are guesses):** under 8 GB RAM, no AVX2 or too little disk: **no assistant**; 8–11 GB: 1–2B; 12–23 GB: 3–4B; 24 GB+ with a passing bandwidth probe: 7–9B; 7–8B at 16–23 GB only as an "advanced" opt-in. Rule used: the model takes at most about 30% of RAM. Checks: RAM, AVX2 (95.32% of Steam survey PCs have it [S13]), a bandwidth and speed probe, free threads, Vulkan, free disk, battery (Part 3).
7. **Consent flow (Part 4):** nothing AI is installed on the default path; separate unticked cards for memory and the model; "Install" and "Skip" equal in weight; a short trust notice built on the Canadian privacy regulator's key elements [S14]; per-user choice; updates never change it; one-click pause and removal; never nag. Pitfalls found in other installers include "we recommend" next to a consent box (Ubuntu's guide [S15]), defaults-on privacy switches in Windows setup [S16], a bundled licence-and-install tick (elementary [S17]), an ambiguous toggle (Fedora [S18]) and a reported disappearing "set up later" choice (macOS, one admin-forum poster [S19]).
8. **Section 5 (assistant interface):** compares Copilot on Windows, Siri and Apple Intelligence, Gemini on Android and ChromeOS, GNOME and KDE assistants, and Raycast-style launchers on how each opens, shows sources, handles on/off/pause, and handles accessibility, with user complaints. It ends with a WCOS design sketch: a **side chat panel from a taskbar button or shortcut**, **answers that show which memory notes they used**, **no setup or commands**, a clear **On / Paused / Off** state and an **"On this PC"** badge (Part 5.3). Ideas only; no assets copied.
9. **Largest gaps:** no same-machine benchmark for most models; BFCL, IFEval and MMLU come from vendor cards with mixed conditions and mostly full precision; embedding-model and speech-model choices are not researched; accessibility of GNOME and KDE assistants is not researched; legal review of the consent copy is still needed.

## 1. Part 1: Models

### 1.1 How to read the licence column and the allowlist status

The WCOS allowlist [S20] lists **MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, MPL-2.0 and NCSA as Allowed**. It sends **LGPL, CC0 and "anything unusual" to the Coordinator**, and it **denies** GPL/AGPL in statically linked userspace code, SSPL, and unknown or missing licences. Two caveats apply to every row below:

1. **The allowlist is written for crates and other third-party code, not for model weights.** Applying it to weights is a judgement call I am flagging, not a settled rule. The Coordinator should confirm that "Allowed" for code means "Allowed" for weights. (Judgement call.)
2. **"Allowed" here means the licence text matches an allowed SPDX identifier.** It does not cover training-data provenance, model safety or export questions. I did not research those.

Status labels used below: **Allowed** (the SPDX identifier is on the allowlist); **Needs Coordinator OK** (custom licence, so "anything unusual"); **Needs Coordinator OK; recommend DENY** (custom licence that limits use to research/evaluation, which cannot be shipped in a general-purpose OS). The "recommend DENY" call is mine; the allowlist itself would route these to the Coordinator.

Licence identifiers come from each model's Hugging Face licence tag [S21], cross-checked against the model card or licence text where I fetched it. File sizes are the **Q4_K_M GGUF** file sizes from public GGUF repositories (decimal GB; repo names in Appendix A). "RAM to run" is **my guess**: file size plus a fixed overhead of 0.3 GB (files up to 1.5 GB), 0.6 GB (up to 3.5 GB) or 0.9 GB (larger), at a 4,096-token context. That overhead was chosen to cover the measured peak-RAM overhead of 0.2 to 0.8 GiB over file size for ten models in one CPU test [S4]. Long contexts will cost more.

### 1.2 Master table: licence, allowlist status, size, RAM

| # | Model | Params | Licence (exact) | WCOS allowlist status | Q4_K_M file | RAM to run (guess) | Sources |
|---|---|---|---|---|---|---|---|
| 1 | Phi-3-mini-4k-instruct | 3.82B | MIT | **Allowed** | 2.39 GB | 3.0 GB | [S22] |
| 2 | Phi-3.5-mini-instruct | 3.82B | MIT | **Allowed** | 2.39 GB | 3.0 GB | [S23] |
| 3 | Phi-4-mini-instruct | 3.84B | MIT | **Allowed** | 2.49 GB | 3.1 GB | [S24] |
| 4 | Qwen2.5-1.5B-Instruct | 1.54B | Apache-2.0 | **Allowed** | 0.99 GB | 1.3 GB | [S25] |
| 5 | Qwen2.5-3B-Instruct | 3.09B | Qwen Research License (custom, research/evaluation only) | **Needs Coordinator OK; recommend DENY** | 1.93 GB | 2.5 GB | [S26][S27] |
| 6 | Qwen2.5-7B-Instruct | 7.62B | Apache-2.0 | **Allowed** | 4.68 GB | 5.6 GB | [S28] |
| 7 | Qwen3-1.7B | 2.03B (incl. embeddings) | Apache-2.0 | **Allowed** | 1.11 GB | 1.4 GB | [S21] |
| 8 | Qwen3-4B | 4.02B | Apache-2.0 | **Allowed** | 2.50 GB | 3.1 GB | [S29] |
| 9 | Qwen3-8B | 8.19B | Apache-2.0 | **Allowed** | 5.03 GB | 5.9 GB | [S21] |
| 10 | Qwen3.5-2B | 2.27B | Apache-2.0 | **Allowed** | 1.28 GB | 1.6 GB | [S1] |
| 11 | Qwen3.5-4B | 4.66B | Apache-2.0 | **Allowed** | 2.74 GB | 3.3 GB | [S1] |
| 12 | Qwen3.5-9B | 9.65B | Apache-2.0 | **Allowed** | 5.68 GB | 6.6 GB | [S30] |
| 13 | Mistral-7B-Instruct-v0.3 | 7.25B | Apache-2.0 | **Allowed** | 4.37 GB (old (2024) model) | 5.3 GB | [S31] |
| 14 | Ministral-3-3B-Instruct-2512 | 3.85B | Apache-2.0 | **Allowed** | 2.15 GB | 2.8 GB | [S32] |
| 15 | Ministral-3-8B-Instruct-2512 | 8.92B | Apache-2.0 | **Allowed** | 5.20 GB | 6.1 GB | [S33] |
| 16 | Ministral-8B-Instruct-2410 | 8.02B | Mistral AI Research License (MRL; custom, research only) | **Needs Coordinator OK; recommend DENY** | n/a (no GGUF size fetched) | n/a | [S34][S35] |
| 17 | Llama-3.2-1B-Instruct | 1.24B | Llama 3.2 Community License (custom) | **Needs Coordinator OK** | 0.81 GB | 1.1 GB | [S36] |
| 18 | Llama-3.2-3B-Instruct | 3.21B | Llama 3.2 Community License (custom) | **Needs Coordinator OK** | 2.02 GB | 2.6 GB | [S36] |
| 19 | Llama-3.1-8B-Instruct | 8.03B | Llama 3.1 Community License (custom) | **Needs Coordinator OK** | 4.92 GB | 5.8 GB | [S37] |
| 20 | Gemma-2-2B-it | 2.61B | Gemma Terms of Use (custom) | **Needs Coordinator OK** | 1.71 GB | 2.3 GB | [S38][S3] |
| 21 | Gemma-2-9B-it | 9.24B | Gemma Terms of Use (custom) | **Needs Coordinator OK** | 5.76 GB | 6.7 GB | [S38][S3] |
| 22 | Gemma-3-1B-it | 1.00B | Gemma Terms of Use (custom) | **Needs Coordinator OK** | 0.81 GB | 1.1 GB | [S39][S3] |
| 23 | Gemma-3-4B-it | 4.30B | Gemma Terms of Use (custom) | **Needs Coordinator OK** | 2.49 GB | 3.1 GB | [S39][S3] |
| 24 | Gemma-3-12B-it | 12.19B | Gemma Terms of Use (custom) | **Needs Coordinator OK** | 7.30 GB | 8.2 GB | [S39][S3] |
| 25 | Gemma-4-E2B-it | 2.3B effective / 5.1B with embeddings | Apache-2.0 | **Allowed** | 3.11 GB | 3.7 GB | [S2] |
| 26 | Gemma-4-E4B-it | 4.5B effective / 8.0B with embeddings | Apache-2.0 | **Allowed** | 4.98 GB | 5.9 GB | [S2] |
| 27 | SmolLM2-1.7B-Instruct | 1.71B | Apache-2.0 | **Allowed** | 1.06 GB | 1.4 GB | [S40] |
| 28 | SmolLM3-3B | 3.08B | Apache-2.0 | **Allowed** | 1.92 GB | 2.5 GB | [S41] |
| 29 | Granite-4.0-micro | 3.40B | Apache-2.0 | **Allowed** | 2.10 GB | 2.7 GB | [S42] |
| 30 | Granite-4.0-h-tiny (MoE) | 6.94B total (about 1B active per the card family; not re-verified) | Apache-2.0 | **Allowed** | 4.25 GB | 5.2 GB | [S42] |
| 31 | Granite-4.2-3b | 3.66B | Apache-2.0 | **Allowed** | ~2.30 GB (size estimated from parameter count (no GGUF listing fetched)) | ~2.9 GB | [S43] |
| 32 | LFM2-1.2B | 1.17B | LFM Open License v1.0 (custom; commercial use free only under USD 10M annual revenue) | **Needs Coordinator OK** | 0.73 GB | 1.0 GB | [S44][S45] |
| 33 | Olmo-3-7B-Instruct | 7.30B | Apache-2.0 | **Allowed** | ~4.40 GB (size estimated from parameter count) | ~5.3 GB | [S46] |
| 34 | gpt-oss-20b (MoE) | 20.91B | Apache-2.0 | **Allowed** | ~12.00 GB (no Q4_K_M; ships MXFP4; size is a rough estimate; out of reach for the tiers below) | ~12.9 GB | [S47] |

**Notes on the table**

- **Traps.** Qwen2.5-3B is not Apache-2.0, even though the 1.5B and 7B models in the same family are [S48]. Its licence limits use to research or evaluation [S27]. Ministral-8B-2410 is under the Mistral Research License [S35][S34]; the newer Ministral 3 (2512) models are Apache-2.0 [S32]. Do not confuse them.
- **Gemma changed licence.** Gemma 2 and 3 use the custom Gemma Terms of Use [S3]. Those terms bind the user to a separate Prohibited Use Policy and reserve Google's right to restrict use "remotely or otherwise" if it believes the terms are violated [S3]. Gemma 4 is tagged Apache-2.0 [S2], so the same model family is Allowed from Gemma 4 on.
- **Llama licence terms to put in front of the Coordinator.** A licence request is required above 700 million monthly active users, and distributors must provide a copy of the agreement and prominently display "Built with Llama" [S36]. These are workable but non-standard obligations, which is why they sit in "anything unusual".
- **LFM2** is free for commercial use only below a USD 10 million annual revenue "Threshold" [S45]. It is a custom licence, so Coordinator OK is needed.
- **Mixture-of-experts and "effective parameter" models.** Granite-4.0-h-tiny is a mixture-of-experts model. Gemma 4 E2B/E4B count "effective" parameters, so their files are much bigger than the name suggests (E2B is a 3.11 GB file) [S2]. gpt-oss-20b does not come as Q4_K_M; I list it only to show it is out of reach for ordinary PCs.
- **Estimated sizes** (marked "~"): Granite-4.2-3b, Olmo-3-7B and gpt-oss-20b had no usable GGUF listing in my queries, so I estimated from the parameter count. Treat them as rough.

### 1.3 CPU-only speed: what has actually been measured

**Method note.** I could not run models myself on a range of hardware, so every number below comes from a published source that names the machine. No source covers all models on one machine. Where a row is from a different quant than Q4_K_M I say so. Generation speed ("tg", tokens per second while writing the answer) and prompt speed ("pp", tokens per second while reading the input) behave differently: generation is limited mostly by memory bandwidth, prompt reading mostly by compute [S7][S12].

**Table A. Old low-end laptop floor.** Intel i5-7200U (2 cores, 4 threads, 15 W), 19 GB RAM, no GPU, llama.cpp b11554, 2 threads, 4,096 context, Q4_K_M files from one quantiser. One background program kept a CPU thread busy during the runs, so the author expects about 8% higher numbers on an idle machine [S4].

| Model | Generation t/s | Prompt t/s | First token (362–429-token prompt) | Peak RAM | Author's 20-question sanity check |
|---|---|---|---|---|---|
| Qwen 3.5 0.8B | 18.9 | 76.8 | 5.3 s | 765 MiB | 12/20 |
| Llama 3.2 1B | 15.9 | 48.6 | 8.5 s | 1,032 MiB | 14/20 |
| Qwen 2.5 1.5B | 13.0 | 31.1 | 14.3 s | 1,173 MiB | 15/20 |
| Qwen 3.5 2B | 9.1 | 26.0 | 12.7 s | 1,517 MiB | 14/20 |
| Gemma 4 E2B | 7.1 | 18.5 | 17.0 s | 3,880 MiB | 18/20 |
| SmolLM3 3B | 6.2 | 14.9 | 33.5 s | 2,269 MiB | 16/20 |
| Llama 3.2 3B | 5.8 | 14.6 | 28.2 s | 2,517 MiB | 16/20 |
| Phi-4 mini | 5.3 | 12.1 | 28.9 s | 3,043 MiB | 15/20 |
| Qwen 3.5 4B | 4.2 | 12.0 | 40.8 s | 3,168 MiB | 19/20 |
| Gemma 4 E4B | 3.9 | 11.2 | 36.2 s | 6,002 MiB | 20/20 |

The same source reports that llama.cpp's server prompt cache, on by default, added up to 2.4 GB of RAM after 24 requests and can be switched off with a cache flag, and that when another program used one CPU thread, 4 inference threads made generation 52 times slower than 3 threads [S4]. Both are packaging lessons: **cap the cache and leave a core free**.

**Table B. Modern laptop reference.** Intel Core i7-14700HX, 32 GB DDR5-5600 (65 GB/s as stated by the poster), llama-bench, 8-bit KV cache. A community post with one run per row; the quants are Unsloth "UD-Q4_K_XL" dynamic quants, which are close to but not identical with Q4_K_M (my understanding is that they are slightly larger; not verified) [S5].

| Model (quant) | Generation t/s |
|---|---|
| Qwen3-0.6B (Q8_0) | 86 |
| Gemma-3-1B (Q8_K_XL) | 42 |
| SmolLM3-3B (Q4_K_XL) | 27 |
| Llama-3.2-3B (Q4_K_XL) | 25 |
| Granite-4.0-micro (Q4_K_XL) | 24 |
| Qwen3-4B-Instruct-2507 (Q4_K_XL) | 20 |
| Gemma-3-4B (Q4_K_XL) | 20 |
| Phi-4-mini (Q6_K) | 18 |
| Gemma-3n-E4B (Q4_K_XL) | 13 |
| Llama-3.1-8B (Q4_K_XL) | 11 |
| Qwen3-8B (Q4_K_XL) | 9 |
| Gemma-3-12B (Q4_K_XL) | 7 |
| Granite-4.0-h-tiny, MoE (Q4_K_XL) | 29 |
| gpt-oss-20b, MoE (MXFP4) | 23 |

**Table C. Low-end single-board reference.** Raspberry Pi 5 (16 GB), llama.cpp, Q4_K_M, community-submitted results from an aggregator (single tests; one Llama 3.2 1B entry of 14.5 t/s is flagged "unusual" by the aggregator and is excluded) [S6].

| Model | Generation t/s |
|---|---|
| Qwen2.5 1.5B Instruct | 11.9 |
| Llama 3.2 1B Instruct | 10.8 |
| Gemma 3 1B | 10.4 |
| Qwen3 1.7B | 10.4 |
| SmolLM3 3B | 6.1 |
| Qwen2.5 3B Instruct | 6.0 |
| Granite 4.1 3B | 4.8 |
| Qwen3 4B | 4.7 |
| Llama 3.2 3B | 4.4 |
| Phi-4 Mini | 2.9 |

**Table D. 7–9B class on ordinary desktop CPUs (virtual machines).** Qwen3-8B Q4_K_M (5.03 GB) with llama.cpp: 7.77 t/s on a Ryzen 5 5600 VM (37.4 GB/s measured bandwidth), 5.03 t/s on an i5-10400H VM (34.1 GB/s), 3.75 t/s on an i7-10700 VM (20.7 GB/s). The author's rule "tokens/s is about memory bandwidth divided by model size in memory" was within 10% of the measurement on two machines (104% and 91% of prediction) and 74% on the third, which ran out of cores before it ran out of bandwidth [S7].

**What the measurements say (my reading, partly judgement):**

- **Modern 3–4B models write at about 20–27 tokens/s on a fast-memory modern laptop (Table B) but only about 4–6 tokens/s on a 2018-era dual-core laptop (Table A) and 3–6 on a Pi 5 (Table C).** That is a 5× spread for the same model. The installer must therefore **measure the PC**, not just read its RAM.
- **7–9B dense models are 4–11 tokens/s on CPU** across Tables B and D. That is usable for background tasks (index, summarise overnight) and borderline for live chat on anything but fast-memory machines. (Judgement.)
- **Prompt reading is the hidden cost for "answer from my notes".** At the Table A rates (12–77 t/s), reading a 3,000-token context would take about 40 s (Qwen 3.5 0.8B at 76.8 t/s), about 62 s (Llama 3.2 1B at 48.6 t/s) and up to about 250 s (Phi-4 mini at 12.1 t/s). These are my extrapolations from the measured rates, assuming the rate stays constant at that length; real rates fall as context grows. This is why retrieval should pass **a few short note excerpts, not whole notes**.
- **Mixture-of-experts models are faster than dense models of the same file size** (Granite-4.0-h-tiny at 29 t/s versus 24 t/s for the 3B dense Granite micro in Table B), at the cost of more RAM (4.25 GB file versus 2.10 GB). The bandwidth rule overpredicts MoE speed by 7–23% in the same bandwidth study [S7].

**Integrated GPUs (Vulkan, SYCL).** Short version: **an iGPU shares the same RAM as the CPU, so it helps prompt reading much more than it helps writing.**

- Intel Core Ultra 7 258V (Xe2 iGPU), Llama-2-7B Q4_0, llama.cpp: CPU 25.05 pp / 11.59 tg; Vulkan 44.65 pp / 5.54 tg; SYCL FP16 526.38 pp / 13.51 tg [S12]. Vulkan was **slower than the CPU at generation** on that machine; SYCL was 21× faster at prompt reading and about 17% faster at generation.
- AMD Radeon 780M, llama.cpp Vulkan, Llama 7B Q4_0: community results of roughly 16.6 to 21.3 tg and 205 to 350 pp tokens/s [S49]; a smaller AMD iGPU of the same family: 17.7 to 18.9 tg, 187 to 219 pp from two entries [S50]. I found no same-machine CPU run to compare with, so I cannot state a speedup for AMD iGPUs. (Gap.)
- **Judgement:** treat iGPU offload as an optional optimisation to **probe at install time** (does Vulkan work, is it faster than CPU on a 10-second test?), never as a requirement. The CPU path must work alone.

### 1.4 Quality for summarising, Q&A over notes and tool calling

**Read this first.** These figures are the numbers each vendor printed on its own card, plus a few third-party tables printed on other cards. They are **not** one consistent test: different harnesses, shots, thinking modes and BFCL versions (v2, v3 and v4 scores are **not comparable**). Almost all were measured at full precision, not Q4 (Llama 3.2's card also lists quantised variants [S51]). A "–" means I fetched the card and found no such figure; it does not mean the model is bad.

| Model | IFEval (following instructions) | BFCL (tool calling) | MMLU / MMLU-Pro (knowledge) | Other | Source |
|---|---|---|---|---|---|
| Llama 3.2 1B | 59.5 | 25.7 (v2) | MMLU 49.3 | TLDR9+ summarisation rougeL 16.8 | [S51] |
| Llama 3.2 3B | 77.4 | 67.0 (v2) | MMLU 63.4 | TLDR9+ rougeL 19.0 | [S51] |
| Llama 3.1 8B | 80.4 | 67.1 (v2) | MMLU 69.4 | TLDR9+ rougeL 17.2 | [S51] |
| Phi-3.5-mini | – | – | MMLU 65.5 on Phi-4-mini's table, 69 on its own card (the two cards disagree) | Arena-Hard 34.4 / 37 | [S24][S23] |
| Phi-4-mini | – | – | MMLU 67.3; MMLU-Pro 52.8 | Arena-Hard 32.8 | [S24] |
| Qwen2.5-1.5B | 47.4 (third-party table) | – | – | | [S40] |
| Qwen2.5-3B (not shippable, shown for comparison) | 65.6 (third-party table) | – | MMLU 65.0 | | [S41][S24] |
| Qwen2.5-7B | 71.2 (strict-prompt) | – | MMLU 72.6; MMLU-Pro 56.3 | | [S48][S24] |
| Qwen3-1.7B (no thinking) | 74.0 | 89.5 | Global-MMLU 49.5 | third-party table | [S41] |
| Qwen3-4B (no thinking) | 68.9 | 95.0 | Global-MMLU 65.1 | third-party table | [S41] |
| Qwen3.5-4B | 89.8 | 50.3 (v4) | MMLU-Pro 79.1 | mode not stated in the part I read; likely thinking | [S1] |
| Qwen3.5-9B | 91.5 | 66.1 (v4) | MMLU-Pro 82.5 | as above | [S1] |
| Mistral-7B-Instruct-v0.3 | – | – | MMLU 60.3 (third-party table) | | [S23] |
| Ministral-8B-2410 (MRL) | – | – | MMLU 63.0 (third-party table) | | [S24] |
| Gemma-2-9B | – | – | MMLU 71.3 (third-party table) | | [S24] |
| Gemma 3 1B / 4B / 12B | 80.2 / 90.2 / 88.9 | – | MMLU-Pro 14.7 / 43.6 / 60.6 | Global-MMLU-Lite 34.2 / 54.5 / 69.5 | [S52] |
| Gemma 4 E2B / E4B | – | – | MMLU-Pro 60.0 / 69.4 | Tau2 (agentic tool use) 24.5% / 42.2% | [S2] |
| SmolLM2-1.7B | 56.7 | – | MMLU-Pro (MCF) 19.4 | | [S40] |
| SmolLM3-3B (no thinking / thinking) | 76.7 / 71.2 | 92.3 / 88.8 | Global-MMLU 53.5 / 64.1 | | [S41] |
| Granite-4.0-micro | 82.31 (average) | 59.98 (v3) | MMLU 65.98; MMLU-Pro 44.5 | | [S42] |
| Granite-4.0-h-tiny | 81.44 (average) | 57.65 (v3) | MMLU 68.65; MMLU-Pro 44.94 | | [S42] |
| Granite-4.2-3b | – | 52.41 (v4) | MMLU-Pro 67.84 (condition not stated in the part I read) | | [S43] |
| LFM2-1.2B, Ministral 3 (3B, 8B), Olmo-3-7B, Qwen3-8B | no figure extracted | no figure extracted | no figure extracted | | [S44][S32][S46] |

**What the numbers support (judgement, marked as such):**

- **Summarising.** The only summarisation benchmark I found on the cards is Llama 3.2's TLDR9+ (news-style summaries): 16.8 for 1B, 19.0 for 3B and 17.2 for 8B [S51]. Size beyond about 3B did not help on that test. One benchmark is thin evidence. (Judgement: for short single-note summaries, a 1–4B instruct model is adequate; long notes are limited by prompt-reading time, not quality.)
- **Q&A over notes.** Answers are grounded in retrieved text, so instruction following matters more than world knowledge. IFEval is the closest proxy: models of 3B and up score about 65–90 on their own cards, while 1–1.5B models score 47–60 (Llama 3.2 1B 59.5, SmolLM2 56.7, Qwen2.5-1.5B 47.4) [S51][S40]. (Judgement: below about 2B, the assistant will more often ignore "answer only from the notes".) In the author's own 20-question sanity check, the 0.8–2B models scored 12–15 of 20 against 18–20 for Gemma 4 E2B/E4B and Qwen 3.5 4B [S4].
- **Tool calling.** The BFCL numbers split sharply by size: Llama 3.2 1B scores 25.7 and 3B scores 67.0 on the same v2 test [S51]. BFCL numbers on a third-party table (version not stated in the part I read) put Qwen3 1.7B/4B at 89.5/95.0 and SmolLM3 at 92.3 [S41], while IBM's own v3/v4 numbers for Granite are 52–60 [S42][S43]. Because versions differ, **do not rank across those lines**. (Judgement: for WCOS, the tools are a handful of fixed memory operations such as "search notes", "open note" and "add note", so a **constrained tool schema, JSON-grammar-constrained output and a validation step** matter more than the BFCL rank. llama.cpp supports grammar-constrained decoding [S53].)
- **Thinking modes cost tokens.** Qwen3, Qwen3.5 and SmolLM3 can reason before answering [S41]. On a 4–6 tokens/s PC, a thousand "thinking" tokens is a three-to-four-minute wait. The CPU test above ran with thinking off [S4]. (Judgement: ship with thinking off.)

### 1.5 Candidate shortlist (all "Allowed" unless noted)

These are **my picks from the evidence above**; they are not tested by me.

| Class | First choice | Why | Alternates | Excluded, and why |
|---|---|---|---|---|
| 1–2B | Qwen3-1.7B (1.11 GB) | Apache-2.0; 74.0 IFEval and 89.5 BFCL on a third-party table; 10.4 t/s on a Pi 5 | Qwen3.5-2B (1.28 GB); SmolLM2-1.7B (1.06 GB, weaker IFEval 56.7) | Llama 3.2 1B (needs Coordinator OK; fastest and smallest, but BFCL 25.7); Gemma 3 1B (Gemma Terms) |
| 3–4B | Granite-4.0-micro (2.10 GB) | Apache-2.0; IFEval 82.31; 24 t/s on the fast laptop; 3.4B | Qwen3-4B (2.50 GB; strongest sourced numbers but slow on weak hardware: 4.7 t/s on a Pi 5, and the similar Qwen 3.5 4B managed 4.2 t/s on the old laptop); SmolLM3-3B (1.92 GB; BFCL 92.3); Gemma 4 E2B (3.11 GB; best sanity score 18/20 at 7.1 t/s but 3.9 GB RAM); Phi-4-mini (MIT, but slowest in Tables A and C) | Llama 3.2 3B (custom licence); Gemma 3 4B (custom licence); Qwen2.5-3B (research-only) |
| 7–9B | Qwen3-8B or Qwen3.5-9B (5.0 / 5.7 GB) | Apache-2.0; strongest cards; Qwen3.5-9B IFEval 91.5 | Granite-4.0-h-tiny MoE (4.25 GB; 29 t/s, fastest of the larger models in Table B); Ministral-3-8B (5.20 GB; no figures extracted); Qwen2.5-7B (4.68 GB; older) | Llama 3.1 8B (custom licence); Mistral-7B v0.3 (Apache but 2024-era, MMLU 60.3); Ministral-8B-2410 (research-only) |

**Open items for this part (gaps, not guesses):** no sourced CPU speed for Mistral-7B, Ministral 3, Qwen3.5 on mainstream laptops, or Gemma 4 beyond one old laptop; no sourced benchmark for LFM2-1.2B or Olmo-3-7B; no BFCL for Phi-4-mini; no measurement of Q4_K_M versus full-precision quality loss for these models. The embedding model that the memory package needs for search is **not covered** in this file.

## 2. Part 2: Runtimes

All six candidate runtimes are permissively licensed, so none is blocked by the allowlist [S20]. The differences are in hardware coverage, model format and packaging.

| Runtime | Licence (SPDX) / allowlist | CPU path | iGPU and GPU backends | Model format | Packaging notes |
|---|---|---|---|---|---|
| **llama.cpp (with ggml)** | MIT / **Allowed** [S8] | Yes; the default build is CPU, with optional BLAS (for example OpenBLAS) [S9] | The build guide lists SYCL (Intel), CUDA, MUSA, HIP (AMD ROCm), Vulkan, CANN, ZenDNN, Arm KleidiAI, OpenCL, OpenVINO and Hexagon backends [S9] | GGUF (the format behind every size in Part 1) | Already packaged in Debian (source package llama.cpp, version 1:1.1.1+dfsg-1 shown on the tracker) [S10] and present as a source package in Ubuntu with library, tool and systemd-service packages [S54]. Backends can be built as dynamically loaded libraries (GGML_BACKEND_DL), so one binary can serve machines with different GPUs [S9]. |
| **ONNX Runtime GenAI** | MIT / **Allowed** [S55] | Yes (CPU is listed first) | CPU, CUDA, DirectML, TensorRT-RTX, OpenVINO, QNN and WebGPU are listed; an "AMD GPU" row exists but I could not read its contents; **no Vulkan** [S56] | ONNX models (not GGUF; I did not verify the conversion path) | Python wheels: onnxruntime-genai 0.20.0 Linux x86_64 wheel is 7.6 MB [S57]; the matching CPU onnxruntime 1.32.0 wheel is 27.8 MB [S58]. |
| **MLC LLM** | Apache-2.0 / **Allowed** [S59] | Not shown in the README's platform table, so I cannot confirm a CPU-only path [S60] | Vulkan and ROCm on AMD, Vulkan and CUDA on NVIDIA, Vulkan on Intel, Metal on Apple, WebGPU, OpenCL on Android [S60] | Its own compiled model libraries (it describes itself as a machine-learning compiler) [S60] | Per-model, per-platform compilation is a heavy packaging burden. Packaged wheel sizes not fetched. |
| **candle** | MIT OR Apache-2.0 / **Allowed** [S61][S62] | Yes: optimised CPU backend with optional MKL on x86 [S62] | CUDA; Accelerate on macs; WebAssembly. **No Vulkan or SYCL listed** [S62] | Safetensors, plus examples that load llama.cpp-style quantised (including GGUF) models [S62] | A Rust library, so it links into a Rust codebase as a crate; no separate runtime binary to package. Speed relative to llama.cpp is **not measured here (gap)**. |
| **ExecuTorch** | BSD / **Allowed** [S63] | Yes, through the XNNPACK CPU backend [S64] | Vulkan GPU backend, plus Qualcomm, MediaTek and others [S64] | Its own ".pte" files exported from PyTorch [S64] | PyPI wheel 25.3 MB on Linux x86_64 (the README says the default Linux wheel is the CUDA build) [S65]. A "selective build" can link only the needed operators [S64]. Heavy export step per model. |
| **OpenVINO (with OpenVINO GenAI)** | Apache-2.0 / **Allowed** [S66][S67] | Yes. **Supported CPUs listed are Intel** (Core Ultra, Xeon, Atom and 6th–14th-generation Core families); I saw no AMD CPUs on the list [S11] | Intel GPUs (via the GPU device); no AMD GPU support listed [S11][S67] | OpenVINO IR format | PyPI wheels: openvino 60.6 MB and openvino-genai 7.8 MB for Linux x86_64 [S68][S69]. Because AMD CPUs are not on the supported list, it cannot be the only runtime. |

**Which to use (judgement):**

1. **llama.cpp as the single runtime.** It is MIT, runs on plain CPUs, has the widest iGPU coverage (Vulkan and SYCL, plus an OpenVINO backend for Intel hardware), uses GGUF files, which is how every size in Part 1 was measured, and is already packaged by Debian and Ubuntu [S10][S54]. All the CPU and iGPU benchmark evidence in Part 1.3 was produced with it.
2. **Ship llama.cpp's CPU backend by default and the Vulkan backend as an optional extra.** The dynamic-backend option lets one package carry both and choose at run time [S9].
3. **Treat the Vulkan backend's build dependencies as a licence to-do.** The build guide says Shaderc, glslang and SPIRV-Tools are linked into the Vulkan backend [S9]. I did **not** check the licences of those three; check them against the allowlist before enabling Vulkan in the package. (Gap.)
4. **CPU-feature builds matter.** The build docs show a "native" CPU option [S9]. **A distribution package must not be built for the build machine's own CPU**, or it will crash on older machines (my inference). A summary I read says ggml can build several CPU variants and pick the best at run time with GGML_CPU_ALL_VARIANTS, and can install backends to a fixed directory [S70]. I did not read the code, so verify before relying on it. Steam's survey shows AVX2 on 95.32% of surveyed PCs [S13], so about one in twenty surveyed PCs lacks it; the installer check in Part 3 must detect that.
5. **Keep ONNX Runtime GenAI and ExecuTorch as fallbacks, not primaries.** Both need per-model conversion and neither lists Vulkan support for the AMD or Intel iGPUs that WCOS targets.
6. **Voice input (needed by section 5)** can use whisper.cpp from the same project, MIT-licensed [S71]. It needs its own speech model; I did not research speech-model licences or sizes. (Gap.)
7. **Release asset sizes.** I could not retrieve per-asset sizes for llama.cpp's binary releases (my fetch of the release page returned the changelog but no asset list) [S72]. Measure them when building the package.

## 3. Part 3: Hardware tiers for the "Recommended for this PC" installer step

### 3.1 What the installer should check, and why

| Check | Why it matters | How to read it | Evidence |
|---|---|---|---|
| **Total and available RAM** | The model is loaded into RAM; a model that does not fit is killed or makes the PC swap. The OS and the user's own apps still need most of the memory. | Standard OS memory counters | RAM to run is file size plus 0.2–0.8 GiB at 4k context [S4] |
| **CPU instruction set (AVX2, FMA, F16C)** | The fast CPU code paths need them; roughly 1 in 20 surveyed PCs lacks AVX2. | CPU flags | AVX2 on 95.32% of Steam survey systems (gamer-skewed sample) [S13] |
| **Memory speed and channels (measured, not read)** | Generation speed is about memory bandwidth divided by model size, within about 10% on two of three machines tested, and 74% on a third that ran out of cores first [S7]. | Run a short bandwidth probe. A badly built probe can read half the real value [S7], so test the probe itself. | [S7] |
| **CPU cores and a speed probe** | A 2-core CPU managed 4–6 tokens/s on 3–4B models; a fast 14700HX managed 20–27 [S4][S5]. RAM alone cannot tell them apart. | After download, run a 5–10 second generation test with the chosen model; show the result as "fast / OK / slow" | [S4][S5] |
| **Free CPU threads** | With a background program using one thread, 4 inference threads ran 52× slower than 3 threads [S4] | Use physical cores minus one | [S4] |
| **iGPU and Vulkan** | Helps prompt reading (SYCL 21× on one Intel machine) but can be slower than the CPU at generation (Vulkan on the same machine) [S12] | Enumerate Vulkan devices; if present, run a 10-second A/B test against the CPU | [S12][S49] |
| **Free disk** | Model files are 0.7–7.3 GB (Part 1.2), before the memory index, which I did not size (gap). | Free space on the target volume | Part 1.2 |
| **Battery and thermals** | Sustained inference loads every core; on battery or a thin chassis this drains and heats the PC. | Battery or mains state: on Linux, the power-supply class in sysfs [S73]. I found no standard cross-vendor thermal-headroom signal. | [S73]; judgement |

### 3.2 Proposed tiers (all numeric boundaries are **my guesses**, built from the evidence above)

I used one rule: **the model should take no more than about 30% of total RAM** (guess), so the user's browser and apps keep the rest. With the "RAM to run" column in Part 1.2, that gives:

| Tier | Detected PC | Offer | Reasoning | Memory budget at 30% |
|---|---|---|---|---|
| **T0: none** | Under 8 GB RAM, **or** no AVX2, **or** under about 6 GB free disk, **or** the speed probe predicts under 3 tokens/s for the smallest model | **No assistant model.** Explain why in plain words. Offer the memory package without a model if it can work that way (not researched here). | Under 8 GB a 1–2B model would still fit the 30% budget on paper (6 GB gives 1.8 GB), but a desktop plus browser leaves little headroom, so I follow the owner's example boundary of 8 GB (guess). The 2018-era dual-core in Table A reached 4–6 t/s for 3–4B, so 3 t/s is a rough floor for "usable" (guess). | n/a |
| **T1: small** | 8–11 GB RAM | **1–2B** (first choice Qwen3-1.7B, 1.11 GB file, about 1.4 GB RAM) | 30% of 8 GB is 2.4 GB; the 3–4B class needs 2.8–3.3 GB | 2.4–3.3 GB |
| **T2: standard** | 12–23 GB RAM | **3–4B** (first choice Granite-4.0-micro; alternates Qwen3-4B, SmolLM3-3B, Gemma 4 E2B) | 30% of 12 GB is 3.6 GB, which fits 3–4B (3.1–3.3 GB); at 16 GB a 4B uses about 20% | 3.6–6.9 GB |
| **T3: large** | 24 GB or more **and** the bandwidth probe predicts at least 5 tokens/s for the 8B file | **7–9B** (Qwen3-8B or Qwen3.5-9B; the Granite MoE as the fast alternative) | 30% of 24 GB is 7.2 GB, which fits 7–9B (5.9–6.6 GB). 7–9B ran at 4–11 t/s in Tables B and D, so the probe decides. | 7.2 GB and up |
| **Advanced opt-in** | 16–23 GB RAM, probe passes | A **7–8B** choice shown as "advanced, uses about 6 GB, slower" and **never pre-selected** | 5.3–6.6 GB is 23–41% of 16–23 GB, at or above the guessed budget | n/a |

**How the distribution of real machines affects this.** In the Steam survey, 16 GB is the largest RAM bucket (41.39%), followed by 32 GB (37.38%); 8 GB is 7.26% and 12 GB is 2.40% [S13]. Steam skews towards gaming PCs, so **real-world machines probably have less RAM than this** (a guess). The default should therefore be T2 (3–4B), not T3.

**Rules that go with the tiers (design suggestions):**

1. Never pick a tier automatically for the user; only **recommend** one, and always keep a smaller option and "No assistant model" available.
2. Re-run the check later (new RAM, new hardware) and offer to resize; never auto-download a bigger model.
3. Run indexing and long jobs only on mains power and when idle, with at most physical cores minus one (lesson from the 52× slowdown) [S4].
4. Cap the server's prompt cache (it grew by 2.4 GB in one test) [S4].
5. Ship with thinking mode off (Part 1.4).

## 4. Part 4: Install-time optional packages and consent

**Scope.** WCOS ships AI memory and any assistant model as **separate optional packages**, **off by default**, with a **trust notice** and a **"Recommended for this PC" step** driven by the hardware check in Part 3. This part reviews how other installers handle optional extras, what regulators and design researchers say to avoid, and ends with a consent flow for WCOS. It is a design review, **not legal advice**; the Coordinator should have counsel review the final wording.

### 4.1 What other installers do (and the pitfall each one shows)

| Installer | What it offers at install or first boot | What I could verify | Pitfall to avoid |
|---|---|---|---|
| **Ubuntu desktop installer (24.04)** | A step for third-party software: graphics and Wi-Fi drivers, plus additional media formats | The official guide says the step "can improve device support and performance" and "We recommend that you enable both options" [S15]. Tutorial pages I saw only through a search summary say both boxes start unticked; I did not verify the default myself. | The installer's own guide pushes the user towards ticking ("we recommend"). A recommendation next to a consent box works as a nudge. Keep "recommended" for hardware fit only. |
| **Fedora Workstation** | The Anaconda installer does not ask. A **third-party repositories** choice appears in GNOME Initial Setup after the first boot (from a search summary, not a page I read) | A Fedora Discussion thread titled "Welcome screen 'third party repository' enable/disable toggle is confusing" shows a user who could not tell which control enables them; a reply says clicking "Enable Third-Party Repositories" enables them [S18]. | A toggle whose current state and the action it performs are ambiguous. Use two plainly worded buttons or one checkbox with a stated state. |
| **elementary OS installer** | One checkbox: "Include third-party proprietary drivers when installing. I agree to their respective licenses and terms of use." | A code-documentation site describes it as a single compound agreement covering including the drivers, accepting their licences and vendor terms [S17]. (Secondary source; it quotes the installer's source file.) | **Bundling** an install choice with acceptance of third-party legal terms in one tick. Keep the choice and the licence acceptance as separate steps. |
| **Windows 11 setup (OOBE)** | A privacy-settings screen with several switches (location, find my device, diagnostics, tailored experiences) | An independent review says all of these are "otherwise enabled by default" in the setup screen [S16]. Microsoft's own compliance guide documents the "default state if the setup experience is suppressed" per setting [S74]. | Defaults that favour data collection. This is the pattern regulators call **preselection** (below). |
| **Windows Recall (opt-in precedent)** | Not at setup; a later opt-in | Microsoft says Recall is not on by default: "If you don't choose to opt in, it will be off by default and snapshots will not be saved"; **each user** must opt in; it can be removed through "Turn Windows features on or off"; it requires Windows Hello and device encryption [S75][S76] | A good precedent for WCOS: **off by default, per user, removable.** Its public reception (see section 5) shows trust still has to be earned. |
| **macOS Setup Assistant** | An Apple Intelligence pane, plus optional analytics and "Improve Siri" sharing | Apple describes "Improve Siri & Apple Intelligence" as an optional setting where turning it on means agreeing to let Apple store and review data [S77]. A community post in an admin forum (one poster, not Apple) claims the macOS 15.3 release candidate removed the "set up later" choice for Apple Intelligence, leaving only "enable" or "go back" [S19]. | **A choice that disappears in an update**, and a pane without a real "No". Never remove "No thanks"; never change the user's choice on an update. |

### 4.2 What regulators and researchers say to avoid

The deceptive-design catalogue and regulator documents agree on a short list. Each item is paired with the rule it implies for WCOS.

| Pattern | Definition (source) | WCOS rule |
|---|---|---|
| **Preselection / pre-ticked boxes** | "The user is presented with a default option that has already been selected for them, in order to influence their decision-making" [S78]. The EDPB's consent guidelines say "The use of pre-ticked opt-in boxes is invalid under the GDPR" and that silence, inactivity or merely proceeding with a service is not an active choice [S79]. The EU Court of Justice held the same for a pre-ticked cookie box in Planet49 (from a search summary; I did not read the judgment) [S80]. | Every AI-related box starts **unticked**. |
| **Confirmshaming** | Opt-out labels "worded in a derogatory or belittling manner" [S81] | The decline button says plainly "No thanks" or "Not now". No guilt wording. |
| **False hierarchy** (visual weight) | A swept-site review describes making "ACCEPT ALL" larger, bolder and more colourful while the most privacy-protective choice is smaller and dull [S82] | "Install" and "Skip" are the **same size, style and prominence**. |
| **Nagging** | Repeated interruptions to reconsider; the OPC found nagging in 15% of interactions on swept sites and apps, and 30% in account registration and deletion flows [S82] | Ask **once** at install. After a "No", do not prompt again; leave a passive entry in Settings. |
| **Bundled and vague consent** | The EDPB asks for separate consent per purpose and says users must be able to withdraw as easily as they gave consent; it also notes "click fatigue" from too many consent requests [S79] | One decision for memory, one for the assistant model; keep the install page short. |
| **Dark patterns in general** | The FTC's September 2022 staff report names pre-checked boxes as a "preselection" pattern (from a search summary; I could not fetch the report PDF) [S83]. EDPB Guidelines 03/2022 group deceptive-design patterns into categories such as Stirring (emotional steering) and Obstructing [S84]. | Use these documents as the checklist to review the final screens against. |

**Scale of the problem:** Canada's OPC 2024 sweep of 145 websites and apps found at least one deceptive-design indicator in 99% of them, and preselection of less privacy-protective options in 65% where upfront privacy choices were offered [S82]. The EDPB guideline's own example of "installing software" with an optional crash-report consent (an unticked box plus a layered notice) is a close analogue to an installer asking for optional AI extras [S79].

**Canada.** The owner is in Ontario, so the OPC's meaningful-consent guidance is the closest local reference (it concerns PIPEDA, the federal private-sector privacy law). It expects organisations to **emphasise key elements up front** (what personal information is collected, with whom it is shared, the purposes, and meaningful risks), to give **clear yes/no options** for anything beyond what the product needs, to treat consent as **dynamic and ongoing**, and to be ready to **demonstrate compliance** [S14]. Whether PIPEDA applies to a feature that runs locally and sends nothing off the device is a legal question I did not research.

### 4.3 Recommended clean consent flow for WCOS

Design principle: **the default path through the installer installs no AI at all.** Everything below is a side path the user chooses to enter. This follows the owner's decision that memory and any assistant model are separate, optional and off by default.

**Step 0: the normal installer.** No AI wording, no pre-ticked items. One neutral line on an "Optional extras" page: "Optional features. None are installed by default."

**Step 1: "Recommended for this PC" (only if the user opens Optional extras).**
- The check from Part 3 runs **locally**, and the page says so: "We looked at this PC's memory, processor, disk and battery. Nothing was sent anywhere."
- It reports the result in plain words, for example: "This PC has 16 GB of memory and a mid-range processor. A small assistant (about 2.5 GB download) should run at a comfortable speed."
- It shows **one recommended size**, a **smaller** option, and **No assistant model**, with the same visual weight and no pre-selection. "Recommended" means "fits this PC", never "you should install".
- If the PC is in the T0 tier, say so plainly: "This PC does not have enough memory to run an assistant well. You can still use the rest of WCOS." No upsell.
- Show download size, disk space, memory use while running, and an honest speed label (fast / OK / slow) from the short speed probe in Part 3.

**Step 2: two separate cards.** Each card has its own **unticked** checkbox, one line of purpose, and a "Details" link to the full trust notice: (1) **Private notes memory** (the memory package); (2) **Assistant model** (the local model package). Whether the model can be installed without memory is a product decision not made here.

**Step 3: the trust notice** (shown when the user ticks a card; short and layered; the same text is in Settings later). Draft copy for the Coordinator to refine, built on the OPC's key elements [S14]:

> **What this does.** Remembers things you save in WCOS (notes, documents you choose) so you can search and ask questions about them.
> **What it can see.** Only the folders and apps you add. You can see the list and change it at any time.
> **Where it goes.** Everything stays on this PC. Nothing is sent to us or to anyone else. (Add "unless you turn on an online model" only if that option exists.)
> **What it costs.** About 2.5 GB of disk, about 3 GB of memory while running, and some battery.
> **Risks.** It can be wrong. Notes are stored on this PC in a form anyone with access to your account could read. (State the real storage and encryption design here; the Windows Recall debate in section 5 shows why this line matters.)
> **Turn off.** Pause or turn off in one click at any time (Settings, Assistant and memory). "Remove and delete" erases the model and the stored memory.
> [Install] [Not now]

**Step 4: consent record and scope.**
- The choice is **per user**, as Recall's is [S75].
- Store locally which notice version the user accepted and when, so the choice can be shown back to them, and ask again **only when the notice materially changes** (the OPC's "dynamic and ongoing" and accountability principles [S14]).
- **Updates never turn anything on and never remove the ability to say No.** The macOS 15.3 report above is the cautionary tale [S19].

**Step 5: first run.** Nothing is indexed until the user presses **Start** in the app (the same opt-in feel as Recall's "Save snapshots" switch [S75]). A visible state is shown at all times (section 5).

**Step 6: withdrawal is as easy as consent** [S79]. One toggle to pause and one button to remove, on the same Settings page; no confirmation maze, no survey, no "are you sure you want to lose your smart features?" (confirmshaming).

**Step 7: never nag.** After "Not now", do not prompt again [S82]. The only later entry points are Settings and the app launcher, both passive.

**Accessibility of the installer page.** Everything above must work with a keyboard alone and with a screen reader, with no timeouts. That is a design requirement, not a measured result; I did not test any installer for this.

**Checklist for the Coordinator:** (1) no pre-ticked boxes; (2) memory and model separate; (3) "Install" and "Skip" equal in weight; (4) no "recommended" wording on the install choice itself; (5) key elements stated before the tick; (6) off by default and per user; (7) one-click pause and removal; (8) downloads start only after an explicit Install, show their size, and ask first on a metered connection; (9) updates never change the choice; (10) counsel reviews the notice text.

## 5. Section 5: A user-friendly built-in assistant interface

The owner requires a built-in assistant that ordinary users can use without setup or commands. This section reviews shipping assistants for patterns worth borrowing and mistakes worth avoiding, then ends with a WCOS design sketch. **These are ideas only: no UI assets, wording or layouts are to be copied** (clean-room rule). Where a page I fetched did not cover a topic, the cell says so rather than guessing.

### 5.1 Comparison of shipping assistants

| Assistant | How it is opened | How it shows sources | On / off / pause | Accessibility | What users complain about |
|---|---|---|---|---|---|
| **Copilot on Windows** | Dedicated Copilot key or Windows key + C (full app or a smaller quick view, configurable); a "Hey, Copilot" wake word; pinned to the taskbar and Start by default [S85]. A taskbar "Ask Copilot" toggle exists in Settings [S86] | In Microsoft's documentation for Copilot Chat: inline citations beside the relevant text (hover or select to open the source in a side pane), a **Sources** button below the response listing all sources, and an "Open in" button to the native app [S87]. (That page covers the Microsoft 365 version; I did not verify that the Windows consumer app behaves identically.) | No pause concept found. The taskbar toggle controls whether Copilot appears on the taskbar. An uninstall policy exists, but the policy table shows it applies to **Enterprise and Education, not Pro**, and only if Copilot was not user-installed and not launched in 28 days [S88]; a news report describes it as admin-only on managed devices [S89] | Microsoft publishes a screen-reader guide (Narrator, JAWS, NVDA) for managing Copilot settings by keyboard [S86]. A screen-reader user reported in Nov 2025 that Copilot answers were **clipped in what the screen reader reads** (a 50-item list ended at item 27), a problem first reported in March 2025 and still present [S90] | PCWorld: it "comes pinned to the taskbar on every Windows PC", people "resent seeing Copilot everywhere" and download rivals instead [S91] |
| **Siri and Apple Intelligence** | Say "Siri" or "Hey Siri" [S92]. Typing is available as **Type to Siri**, set under Accessibility → Siri [S93]. (A double-tap-bottom gesture for Type to Siri appeared only in a search summary I did not verify.) | I found **no inline source display** in the pages I read. For privacy, Apple offers an **Apple Intelligence Report**: an exportable log of requests sent off the device to its cloud service; it does not list requests handled on the device [S94][S95] | Apple Intelligence can be turned off; the Siri help page describes the device behaving as plain "Siri" if it is turned off [S92]. Settings let users choose when Siri responds aloud or in text [S93] | Strong, specific options: **Siri Pause Time** (Default, Longer, Longest), speaking rate, spoken-or-text responses, "Always Listen", and "Require 'Siri' for Interruptions" so VoiceOver or Voice Control speech does not cut Siri off [S93] | A September 2026 report lists a vague "Sorry, something went wrong" error that does not say what failed, and many requests demanding an unlocked phone even when "Siri when locked" is on [S96] |
| **Gemini on Android and ChromeOS** | Android: long-press the power button, swipe up from a corner, say "Hey Google", or open the app [S97][S98]. ChromeOS: the **Quick Insert** key (or Launcher + F) opens an in-context menu that includes **Help me write**; **Help me read** is used from the right-click menu on a page or PDF to summarise or ask about it [S99][S100] | Not documented in the pages I read (no finding, not a negative finding) | The Android help page lists separate controls: remove from the Power button, turn off "Hey Google", stop it opening on the lock screen, change the default assistant, delete the app, switch back to Google Assistant [S98]. This **granularity** is a good pattern | An accessibility review says the app "had significant accessibility issues in its early versions" and is now "mostly accessible" [S101] | The app description (as reproduced on an accessibility review site) says the Gemini app **replaces** Google Assistant as the primary assistant, and "some Google Assistant voice features aren't available" (media control, routines) [S101] |
| **GNOME and KDE assistants** | I found **no first-party shipping assistant** in what I read. Third-party GTK and Plasma assistant apps exist, but I did not review them. A 2026 KDE conference talk proposed an "AI-native" Plasma and was expected to divide attendees [S102] | Not researched | In a KDE forum thread, one user listed conditions for accepting an assistant: not installed by default; if installed, not active or in memory on boot; only called up when explicitly run [S103] | Not researched (gap). Orca and AT-SPI behaviour of these apps is unverified. | The same thread shows objections about default installation, resource use and privacy [S103] |
| **Raycast and similar launchers** | AI Chat is a launcher feature, reached from the launcher's root search; also "Quick AI" and custom AI commands [S104]. (I did not find the global hotkey in the page I fetched.) | Settings can open "links in chat answers, sources, and web search results" in an in-app sheet or the default browser; **Web Search** is a per-chat switch that lets the model pull live results [S104] | A **Permissions** setting decides "whether tools need approval before they run"; a "keep this computer awake while AI is working" option is off by default [S104] | A blind VoiceOver user found the setup screens full of unlabeled buttons and the launcher's multi-column layout slower than a rival launcher that reads results as you type [S105]; another blind user wrote an add-on because Raycast's VoiceOver support "isn't great" [S106] | Accessibility, as above |

### 5.2 What to borrow, what to avoid (judgement drawn from the table)

**Borrow**
- **Inline source chips plus a sources list that opens the source beside the answer** (Copilot Chat's pattern [S87]). It is the best match for "show which memory notes were used".
- **A text-first alternative and adjustable waiting time** (Siri's Type to Siri and Pause Time [S93]).
- **Granular controls** rather than one big switch (Gemini's separate shortcut, voice, lock-screen and delete controls [S98]).
- **A privacy log the user can export** (Apple's report [S94]), but make the "local or not" state **visible in real time**, not only after the fact.
- **Tool approval before actions** (Raycast's permissions setting [S104]).
- **Context-menu entry points** ("Help me read" on a page [S100]) so users can ask about the thing in front of them.

**Avoid**
- **Pinning or re-pinning the button without a choice.** It is the headline complaint about Copilot [S91].
- **Replacing something users rely on with a less capable assistant** (Gemini replacing Google Assistant [S101]).
- **Silent or vague errors.** "Something went wrong" with no cause [S96].
- **Answers that screen readers read incompletely** [S90].
- **Unlabeled controls and layouts that slow screen-reader users** [S105].
- **Always-on background cost for a feature the user did not ask for** (the KDE thread's conditions [S103]).

### 5.3 WCOS design sketch (ideas only)

This sketch builds on the consent flow in Part 4 and the tiers in Part 3. It describes **behaviour and states**, not visual style.

**1. Opening.**
- A **taskbar button and a keyboard shortcut** open a **side chat panel** docked to one screen edge, not a full-screen app. Focus lands in the input box; **Esc closes** and returns focus to where the user was.
- The taskbar button **appears only after the user installs the assistant**; it is never pinned by default and never re-added by an update. (Copilot's pinning complaint [S91].)
- The shortcut is user-configurable and is **not assumed to be a special hardware key**.
- **In-context entry points:** a right-click action "Ask about this note" in the notes and files apps, similar in spirit to ChromeOS's right-click "Help me read" [S100].

**2. No setup, no commands.**
- If the assistant is not installed, the panel shows one friendly screen: "The assistant isn't installed on this PC." with [Set up] and [Not now]. [Set up] goes straight to the Part 4 flow ("Recommended for this PC"). No model names, flags or terminal steps are shown unless the user opens "Details".
- After install, the first question works immediately. The model is picked by the Part 3 tier; the user never chooses a quantisation or a runtime.

**3. Answers show which memory notes they used.**
- Each answer ends with a **"Used these notes (3)"** line and a visible chip next to the claim each note supports, in the Copilot style [S87]. Selecting a chip opens the note beside the panel, scrolled to the excerpt used.
- If **no notes matched**, the answer says so in words: "I couldn't find this in your notes. This answer comes from my general knowledge and may be wrong." The label is text, not only colour.
- A **"What I looked at"** disclosure lists exactly which note excerpts went into the model's prompt, so the user can inspect it (similar in spirit to Apple's exportable report [S94], but per answer and immediate).
- The notes are passed as **short excerpts**, not whole files, because prompt reading is the slow part on weaker PCs (Part 1.3).

**4. A clear On / Paused / Off state.**
- Three states, always visible at the top of the panel and in the taskbar button's label and icon: **On** (memory is recording and the assistant answers), **Paused** (memory stops recording; the assistant still answers from what it already has; with "pause for 1 hour / until tomorrow / until I resume"), **Off** (the model is unloaded from memory and nothing is recorded).
- The state is **spoken in words** to screen readers when it changes, using a status-message announcement that does not steal focus (WCAG 2.2 SC 4.1.3 [S107]).
- One Settings page, "Assistant and memory", holds Pause, Off, the folder and app scope, **Remove and delete data**, and the notice text. No survey or "are you sure you will miss smart features" step.

**5. A "local or not" indicator.**
- A permanent badge in the panel header: **"On this PC"** with an icon **and** text. If an online model is ever added (not part of the current plan), the badge changes to **"Online"**, the first use needs a separate confirmation, and every message shows the badge.
- A tiny "Network: not used for this answer" line in "What I looked at" confirms the claim for that answer. This claim is only true if the product actually blocks network access for the local model process; verify before shipping the wording. (Design requirement.)
- Be honest about the limits: "local" is not the same as "private" if the stored notes are not encrypted. The badge links to the storage and encryption note from the trust notice.

**6. Honest speed and a way out.**
- On a slow PC the first words may take 5–40 seconds (Table A [S4]). The panel shows what it is doing ("Searching your notes", "Reading 3 notes", "Writing") with an approximate wait, and a **Stop** button that works at any time.
- Before any action that changes data (create, edit, delete a note), the assistant **asks for approval**; the default is read-only (the permissions pattern [S104]).

**7. Accessibility baseline (requirements, not yet tested).**
- Everything (open, ask, stop, move between answers and source chips, change state, close) works **with the keyboard alone**.
- Status changes and the finished answer are exposed to assistive technology as status messages (SC 4.1.3 [S107]); the **full answer is available as one readable block** (the Copilot clipping complaint [S90]); streaming text is announced in sentences, not word by word.
- All controls have accessible names and the panel respects the OS high-contrast, large-text and reduced-motion settings (standard practice; not measured here).
- **Typing is primary; voice is optional.** Voice input can use a local speech model through whisper.cpp (Part 2); answers are read by the user's own screen reader rather than a separate voice. Where voice is used, offer a **longer waiting time** like Siri's Pause Time [S93].
- Review with real screen-reader users (Orca on Linux) before release; none of the shipping assistants above show how their final accessibility was verified.

**8. Plain-language errors.** Every failure says what happened and what to do ("The assistant ran out of memory. Close some apps, or switch to a smaller model in Settings."), never "something went wrong" [S96].

**9. Respect the user's attention.** No unsolicited pop-ups, no badges asking users to try the assistant, no re-prompts after "No" (Part 4).

**Open questions for the owner:** (1) Should the assistant work without the memory package? (2) Is any online model option planned (this changes the "local or not" design)? (3) Which shortcut key is free on the desktop shell? (4) How will notes be stored and encrypted (the trust notice depends on it)?

## 6. Limits, assumptions and what I did not do

- **Nothing here was run by me.** All speeds come from published sources that name their hardware; none covers all models on one machine. Benchmarks are the vendors' own or third-party tables with different harnesses; BFCL versions v2, v3 and v4 are not comparable.
- **Guesses are marked in the text:** RAM overhead (file size plus 0.3 to 0.9 GB), the 30% RAM budget, every tier boundary, the 3 and 5 tokens/s thresholds, the "install tier" copy, and all "judgement" lines.
- **Estimated sizes** are marked "~" (Granite-4.2-3b, Olmo-3-7B, gpt-oss-20b).
- **Search-summary-only claims**, flagged where they appear: the Ubuntu default tick-state, Fedora's first-boot flow, the Planet49 holding, the FTC report's content, ggml's CPU-variant build option, and the Type to Siri gesture.
- **Not researched:** embedding models for the memory search; speech models for voice input; licences of Shaderc, glslang and SPIRV-Tools; llama.cpp release asset sizes; AMD iGPU speed-up versus CPU; legal status of a local-only feature under PIPEDA; GNOME and KDE assistant accessibility; training-data provenance of the models.
- **Allowlist scope.** The allowlist is written for code; applying it to model weights is a flagged judgement.
- **Names.** I name companies and products where needed for the comparison. I do not name any local model-hosting application; sources that discuss such applications were used only for numbers that apply to llama.cpp itself.
- **No side effects.** I did not touch the repository, spend money, create accounts or send messages.

## Appendix A: GGUF repositories queried for Q4_K_M file sizes

- unsloth/Phi-4-mini-instruct-GGUF
- bartowski/Phi-3.5-mini-instruct-GGUF
- unsloth/Qwen3-1.7B-GGUF
- unsloth/Qwen3-4B-GGUF
- unsloth/Qwen3-8B-GGUF
- unsloth/Qwen3.5-2B-GGUF
- unsloth/Qwen3.5-4B-GGUF
- unsloth/Qwen3.5-9B-GGUF
- unsloth/Ministral-3-3B-Instruct-2512-GGUF
- unsloth/Ministral-3-8B-Instruct-2512-GGUF
- bartowski/Qwen2.5-1.5B-Instruct-GGUF
- bartowski/Qwen2.5-3B-Instruct-GGUF
- bartowski/Qwen2.5-7B-Instruct-GGUF
- bartowski/Mistral-7B-Instruct-v0.3-GGUF
- bartowski/Llama-3.2-1B-Instruct-GGUF
- bartowski/Llama-3.2-3B-Instruct-GGUF
- bartowski/Meta-Llama-3.1-8B-Instruct-GGUF
- bartowski/gemma-2-2b-it-GGUF
- bartowski/gemma-2-9b-it-GGUF
- unsloth/gemma-3-1b-it-GGUF
- unsloth/gemma-3-4b-it-GGUF
- unsloth/gemma-3-12b-it-GGUF
- unsloth/gemma-4-E4B-it-GGUF
- unsloth/gemma-4-E2B-it-GGUF
- bartowski/SmolLM2-1.7B-Instruct-GGUF
- unsloth/SmolLM3-3B-GGUF
- unsloth/granite-4.0-micro-GGUF
- unsloth/granite-4.0-h-tiny-GGUF
- unsloth/LFM2-1.2B-GGUF
- bartowski/Phi-3-mini-4k-instruct-GGUF

Granite-4.2-3b, Olmo-3-7B and gpt-oss-20b had no usable listing (see the "~" sizes). Query pattern: huggingface.co/api/models/<repo>?blobs=true [S21].

## Sources

- **[S1]** Qwen3.5-4B model card (Apache-2.0; IFEval, MMLU-Pro, BFCL-V4 table). https://huggingface.co/Qwen/Qwen3.5-4B
- **[S2]** Gemma 4 E4B model card (Apache-2.0; benchmark table incl. E2B/E4B). https://huggingface.co/google/gemma-4-E4B-it
- **[S3]** Gemma Terms of Use (use restrictions via Prohibited Use Policy; Google's right to restrict usage). https://ai.google.dev/gemma/terms
- **[S4]** AI Tool Labs: 10 small models measured on a 2-core laptop CPU (llama.cpp b11554, Q4_K_M). https://aitoollabs.dev/posts/best-small-llm-for-cpu/
- **[S5]** Community CPU-only llama-bench thread (i7-14700HX, DDR5-5600, 65 GB/s). https://www.reddit.com/r/LocalLLaMA/comments/1p90zzi/cpuonly_llm_performance_ts_with_llamacpp/
- **[S6]** Edge LLM benchmark board: Raspberry Pi 5 results (community-submitted). https://edgellm-bench.vercel.app/boards/raspberry-pi-5
- **[S7]** Predicting local LLM speed from memory bandwidth, tested on three CPUs. https://www.bigiron.cc/guides/predicting-local-llm-speed-from-memory-bandwidth-tested-on-three-cpus
- **[S8]** llama.cpp LICENSE (MIT). https://raw.githubusercontent.com/ggml-org/llama.cpp/master/LICENSE
- **[S9]** llama.cpp docs/build.md (backends; GGML_BACKEND_DL; Vulkan build notes). https://raw.githubusercontent.com/ggml-org/llama.cpp/master/docs/build.md
- **[S10]** Debian package tracker: llama.cpp. https://tracker.debian.org/pkg/llama.cpp
- **[S11]** OpenVINO system requirements (supported CPUs and OSes). https://docs.openvino.ai/2026/about-openvino/release-notes-openvino/system-requirements.html
- **[S12]** llama.cpp backend comparison on Intel Core Ultra 7 258V (Xe2 iGPU): CPU vs Vulkan vs SYCL. https://www.reddit.com/r/LocalLLaMA/comments/1gheslj/testing_llamacpp_with_intels_xe2_igpu_core_ultra/
- **[S13]** Steam Hardware & Software Survey, November 2026 (AVX2 95.32%; RAM distribution; gamer-skewed sample). https://store.steampowered.com/hwsurvey/
- **[S14]** Office of the Privacy Commissioner of Canada: Guidelines for obtaining meaningful consent. https://www.priv.gc.ca/en/privacy-topics/privacy-for-businesses/appropriate-handling-of-personal-information/collecting-personal-information-and-consent/consent/gl_omc_201805/
- **[S15]** Ubuntu Desktop 24.04 installation tutorial. https://ubuntu.com/desktop/docs/en/24.04/tutorial/install-ubuntu-desktop/
- **[S16]** Independent Windows news site: Customize your Windows 11 privacy settings (24H2), Oct 2024. https://www.thurrott.com/books/windows-11-field-guide/311538/customize-your-windows-11-privacy-settings-24h2
- **[S17]** elementary installer driver-management documentation (DeepWiki, secondary). https://deepwiki.com/elementary/installer/5.3-driver-management
- **[S18]** Fedora Discussion: welcome screen third-party repository toggle is confusing (2023). https://discussion.fedoraproject.org/t/welcome-screen-third-party-repository-enable-disable-toggle-is-confusing/79391
- **[S19]** Jamf Community post: macOS 15.3 RC Apple Intelligence behaviour (one poster's claim). https://community.jamf.com/general-discussions-2/macos-15-3rc-apple-intellegence-behavior-34987
- **[S20]** WCOS licence allowlist (internal file, read-only reference). <repo>/docs/LICENSE_ALLOWLIST.md
- **[S21]** Hugging Face model API used for licence tags, parameter counts and GGUF file sizes (queried per repo; repo names in Appendix A). https://huggingface.co/docs/hub/api
- **[S22]** Phi-3-mini-4k-instruct model page (MIT tag). https://huggingface.co/microsoft/Phi-3-mini-4k-instruct
- **[S23]** Phi-3.5-mini-instruct model card (MIT; benchmark table incl. Mistral-7B-Instruct-v0.3 column). https://huggingface.co/microsoft/Phi-3.5-mini-instruct
- **[S24]** Phi-4-mini-instruct model card (licence tag MIT; benchmark table). https://huggingface.co/microsoft/Phi-4-mini-instruct
- **[S25]** Qwen2.5-1.5B-Instruct model page (Apache-2.0 tag). https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct
- **[S26]** Qwen2.5-3B-Instruct model page (licence tag 'other / qwen-research'). https://huggingface.co/Qwen/Qwen2.5-3B-Instruct
- **[S27]** Qwen Research License text (Qwen2.5-3B-Instruct LICENSE file; 'Non-Commercial' = research or evaluation only). https://huggingface.co/Qwen/Qwen2.5-3B-Instruct/raw/main/LICENSE
- **[S28]** Qwen2.5-7B-Instruct model page (Apache-2.0 tag). https://huggingface.co/Qwen/Qwen2.5-7B-Instruct
- **[S29]** Qwen3-4B model page (Apache-2.0 tag). https://huggingface.co/Qwen/Qwen3-4B
- **[S30]** Qwen3.5-9B model page (Apache-2.0 tag). https://huggingface.co/Qwen/Qwen3.5-9B
- **[S31]** Mistral-7B-Instruct-v0.3 model page (Apache-2.0 tag). https://huggingface.co/mistralai/Mistral-7B-Instruct-v0.3
- **[S32]** Ministral-3-3B-Instruct-2512 model card (Apache-2.0). https://huggingface.co/mistralai/Ministral-3-3B-Instruct-2512
- **[S33]** Ministral-3-8B-Instruct-2512 model page (Apache-2.0 tag). https://huggingface.co/mistralai/Ministral-3-8B-Instruct-2512
- **[S34]** Ministral-8B-Instruct-2410 model card (licence: mrl). https://huggingface.co/mistralai/Ministral-8B-Instruct-2410
- **[S35]** Mistral AI Research License 0.1 (MRL). https://mistral.ai/licenses/MRL-0.1.md
- **[S36]** Llama 3.2 Community License text (700M-MAU clause, 'Built with Llama' attribution). https://raw.githubusercontent.com/meta-llama/llama-models/main/models/llama3_2/LICENSE
- **[S37]** Llama-3.1-8B-Instruct model page (licence tag llama3.1). https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct
- **[S38]** Gemma 2 model pages (licence tag 'gemma'), e.g. gemma-2-2b-it. https://huggingface.co/google/gemma-2-2b-it
- **[S39]** gemma-3-4b-it model page (licence tag 'gemma'). https://huggingface.co/google/gemma-3-4b-it
- **[S40]** SmolLM2-1.7B-Instruct model card (Apache-2.0; IFEval, MMLU-Pro table). https://huggingface.co/HuggingFaceTB/SmolLM2-1.7B-Instruct
- **[S41]** SmolLM3-3B model card (Apache-2.0; IFEval/BFCL/Global-MMLU tables incl. Qwen3 and Qwen2.5 columns). https://huggingface.co/HuggingFaceTB/SmolLM3-3B
- **[S42]** Granite-4.0-micro model card (Apache-2.0; MMLU, IFEval, BFCL v3 table). https://huggingface.co/ibm-granite/granite-4.0-micro
- **[S43]** Granite-4.2-3b model card (Apache-2.0; BFCL v4, MMLU-Pro). https://huggingface.co/ibm-granite/granite-4.2-3b
- **[S44]** LFM2-1.2B model page (licence 'lfm1.0'). https://huggingface.co/LiquidAI/LFM2-1.2B
- **[S45]** LFM Open License v1.0 text ('Threshold' = USD 10,000,000 annual revenue). https://huggingface.co/LiquidAI/LFM2-1.2B/raw/main/LICENSE
- **[S46]** Olmo-3-7B-Instruct model page (Apache-2.0 tag). https://huggingface.co/allenai/Olmo-3-7B-Instruct
- **[S47]** gpt-oss-20b model page (Apache-2.0 tag, 20.9B parameters). https://huggingface.co/openai/gpt-oss-20b
- **[S48]** Qwen2.5 LLM release blog (licence column per size; Qwen2.5-7B-Instruct table). https://qwenlm.github.io/blog/qwen2.5-llm/
- **[S49]** Token Atlas: Radeon 780M community results (llama.cpp Vulkan). https://tokatlas.github.io/hardware/radeon-780m/
- **[S50]** Token Atlas: hardware page for a smaller AMD iGPU of the same family (URL withheld for privacy; on file with the Coordinator).
- **[S51]** Llama 3.2 model card (benchmark tables for 1B, 3B and Llama 3.1 8B). https://raw.githubusercontent.com/meta-llama/llama-models/main/models/llama3_2/MODEL_CARD.md
- **[S52]** Gemma 3 model card (IFEval, MMLU-Pro, Global-MMLU-Lite by size). https://ai.google.dev/gemma/docs/core/model_card_3
- **[S53]** llama.cpp README (raw). https://raw.githubusercontent.com/ggml-org/llama.cpp/master/README.md
- **[S54]** Ubuntu Launchpad: llama.cpp source package. https://launchpad.net/ubuntu/+source/llama.cpp
- **[S55]** ONNX Runtime GenAI LICENSE. https://raw.githubusercontent.com/microsoft/onnxruntime-genai/main/LICENSE
- **[S56]** ONNX Runtime GenAI README (MIT licence file, supported hardware table). https://raw.githubusercontent.com/microsoft/onnxruntime-genai/main/README.md
- **[S57]** PyPI: onnxruntime-genai 0.20.0 file list (Linux x86_64 wheel 7.6 MB). https://pypi.org/pypi/onnxruntime-genai/0.20.0/json
- **[S58]** PyPI: onnxruntime 1.32.0 file list (Linux x86_64 wheel 27.8 MB). https://pypi.org/pypi/onnxruntime/1.32.0/json
- **[S59]** MLC LLM LICENSE (Apache-2.0). https://raw.githubusercontent.com/mlc-ai/mlc-llm/main/LICENSE
- **[S60]** MLC LLM README (platform/backend table; Apache-2 badge). https://raw.githubusercontent.com/mlc-ai/mlc-llm/main/README.md
- **[S61]** candle LICENSE-MIT. https://raw.githubusercontent.com/huggingface/candle/main/LICENSE-MIT
- **[S62]** candle README (backends; MIT and Apache-2.0 badges). https://raw.githubusercontent.com/huggingface/candle/main/README.md
- **[S63]** ExecuTorch LICENSE (BSD). https://raw.githubusercontent.com/pytorch/executorch/main/LICENSE
- **[S64]** ExecuTorch README (XNNPACK CPU, Vulkan GPU; 'BSD licensed'; PyPI note). https://raw.githubusercontent.com/pytorch/executorch/main/README.md
- **[S65]** PyPI: executorch 1.6.0 file list (Linux x86_64 wheel 25.3 MB). https://pypi.org/pypi/executorch/1.6.0/json
- **[S66]** OpenVINO LICENSE (Apache-2.0). https://raw.githubusercontent.com/openvinotoolkit/openvino/master/LICENSE
- **[S67]** OpenVINO GenAI README (Apache-2.0; CPU/GPU device selection). https://raw.githubusercontent.com/openvinotoolkit/openvino.genai/master/README.md
- **[S68]** PyPI: openvino 2026.5.1 file list (Linux x86_64 wheel 60.6 MB). https://pypi.org/pypi/openvino/2026.5.1/json
- **[S69]** PyPI: openvino-genai 2026.5.1.0 file list (Linux x86_64 wheel 7.8 MB). https://pypi.org/pypi/openvino-genai/2026.5.1.0/json
- **[S70]** ggml PR: automatic selection of best CPU backend (read only via search summary, not fetched). https://github.com/ggml-org/llama.cpp/pull/10606
- **[S71]** whisper.cpp LICENSE (MIT). https://raw.githubusercontent.com/ggml-org/whisper.cpp/master/LICENSE
- **[S72]** llama.cpp release v1.1.1 page. https://github.com/ggml-org/llama.cpp/releases/latest
- **[S73]** Linux kernel docs: power supply class (battery / AC state in sysfs). https://docs.kernel.org/power/power_supply_class.html
- **[S74]** Microsoft Learn: Windows privacy compliance guide. https://learn.microsoft.com/en-us/windows/privacy/windows-privacy-compliance-guide
- **[S75]** Microsoft Support: Privacy and control over your Recall experience. https://support.microsoft.com/en-us/windows/privacy/privacy-and-control-over-your-recall-experience
- **[S76]** Microsoft Learn: Manage Recall for Windows clients. https://learn.microsoft.com/en-us/windows/client-management/manage-recall
- **[S77]** Apple Support: Turn Improve Siri & Apple Intelligence on or off. https://support.apple.com/en-us/127070
- **[S78]** deceptive.design: Preselection. https://deceptive.design/types/preselection/
- **[S79]** EDPB Guidelines 05/2020 on consent (pre-ticked boxes, withdrawal, click fatigue, Example 14). https://www.edpb.europa.eu/system/files/documents/files/file1/edpb_guidelines_202005_consent_en.pdf
- **[S80]** CJEU judgment C-673/17 Planet49 (EUR-Lex page; cited from a search summary, not read). https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex%3A62017CJ0673
- **[S81]** deceptive.design: Confirmshaming. https://deceptive.design/types/confirmshaming/
- **[S82]** Office of the Privacy Commissioner of Canada: 2024 Sweep Report on Deceptive Design Patterns. https://www.priv.gc.ca/en/about-the-opc/what-we-do/international-collaboration/international-privacy-networks/international-privacy-sweep/2024_sweep/opc-sweep-report-2024/
- **[S83]** FTC staff report 'Bringing Dark Patterns to Light' (Sept 2022); PDF fetch failed, so cited from a search summary only. https://search.ftc.gov/system/files/ftc_gov/pdf/P214800%20Dark%20Patterns%20Report%209.14.2022%20-%20FINAL.pdf
- **[S84]** EDPB Guidelines 03/2022 on deceptive design patterns (v2.0). https://www.edpb.europa.eu/system/files/documents/2023-02/edpb_03-2022_guidelines_on_deceptive_design_patterns_in_social_media_platform_interfaces_v2_en_0.pdf
- **[S85]** Microsoft Support: Access Microsoft Copilot on Windows (Copilot key, Win+C, wake word, taskbar). https://support.microsoft.com/en-us/microsoft-365-copilot/access-microsoft-365-copilot-on-windows
- **[S86]** Microsoft Support: Use a screen reader to manage Copilot settings in Windows. https://support.microsoft.com/en-us/accessibility/windows/copilot/use-a-screen-reader-to-manage-copilot-settings-in-windows
- **[S87]** Microsoft Support: Control and review sources of Copilot Chat's responses. https://support.microsoft.com/en-us/microsoft-365-copilot/control-review-sources-copilot-chat
- **[S88]** Microsoft Learn: WindowsAI Policy CSP (RemoveMicrosoftCopilotApp; applies to Enterprise/Education, not Pro). https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai
- **[S89]** How-To Geek: policy to uninstall Copilot on managed Windows 11 devices (Apr 2026). https://www.howtogeek.com/every-windows-11-user-uninstall-copilot-even-managed-devices/
- **[S90]** The Idea Place (a screen-reader user's report): Windows Copilot serves at best half an answer to screen-reading users (Nov 2025). https://theideaplace.net/windows-copilot-serves-at-best-half-an-answer-to-screen-reading-users/
- **[S91]** PCWorld: Microsoft Copilot is the new Internet Explorer. https://www.pcworld.com/article/3043099/microsoft-copilot-is-the-new-internet-explorer.html
- **[S92]** Apple Support: Use Siri on your Apple devices. https://support.apple.com/en-us/105020
- **[S93]** Apple Support: Change Siri accessibility settings on iPhone. https://support.apple.com/guide/iphone/change-siri-accessibility-settings-iphaff1d606/ios
- **[S94]** Apple legal: Apple Intelligence & Privacy (Apple Intelligence Report). https://www.apple.com/legal/privacy/data/en/intelligence-engine/
- **[S95]** Apple Support: Apple Intelligence and privacy on Mac. https://support.apple.com/guide/mac-help/apple-intelligence-and-privacy-mchlfc0d4779/mac
- **[S96]** 9to5Mac: Five ways the new Siri AI is frustrating users (Sept 2026). https://9to5mac.com/2026/09/20/five-ways-that-the-new-siri-ai-is-frustrating-iphone-and-apple-watch-users/
- **[S97]** Android Help: Get started with the Gemini mobile app. https://support.google.com/android/answer/14554984?co=GENIE.Platform%3DAndroid&hl=en
- **[S98]** Gemini Apps Help: Manage or delete the Gemini app on your Android device. https://support.google.com/gemini/answer/16938321?hl=en
- **[S99]** Chromebook Help: Use Quick Insert. https://support.google.com/chromebook/answer/15481991?hl=en
- **[S100]** Chromebook Help: Help me read and Help me write. https://support.google.com/chromebook/answer/14966353?hl=en
- **[S101]** Accessible Android: Google Gemini app review. https://accessibleandroid.com/app/google-gemini/
- **[S102]** The Register: KDE turns 30 and someone's brought an AI-native desktop proposal (Sept 2026). https://www.theregister.com/software/2026/09/18/kde-turns-30-and-someones-brought-an-ai-native-desktop-proposal/5297282
- **[S103]** KDE Discuss: Are there any plans for AI assistant or AI chat integration? (page 2). https://discuss.kde.org/t/are-there-any-plans-for-ai-assistant-or-ai-chat-integration/30487?page=2
- **[S104]** Raycast Manual: AI Chat. https://manual.raycast.com/ai/ai-chat
- **[S105]** Just Text: First impression of Raycast with VoiceOver (May 2024). https://justtext.net/posts/first-impression-of-raycast-with-voiceover/
- **[S106]** r/raycastapp: a blind user's post on Raycast accessibility. https://www.reddit.com/r/raycastapp/comments/1l4b8hn/raycast_team_didnt_listen_to_accessibility/
- **[S107]** W3C WCAG 2.2 Understanding SC 4.1.3 Status Messages. https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html
