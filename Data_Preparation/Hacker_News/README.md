Hacker News Pilot Runbook

This folder contains a fast, cache-first Hacker News incident extraction pipeline.

Primary script:
- hn_pilot.py

Recommended environment:
- Conda env: patience

Quick start
1. Open a terminal
2. Run:
   cd /Users/marmaladian/Documents/Repositories/Cyber-trend-forecasting/Data_Preparation/Hacker_News
   conda activate patience

--------------------------------------------------
1) First full run (1 year, fastest practical settings)
--------------------------------------------------
Use this when building the dataset for the first time.

Command:
python hn_pilot.py \
  --days-back 365 \
  --max-items 0 \
  --use-cache \
  --cache-dir .hn_cache_1year \
  --checkpoint-file hn_checkpoint_1year.json \
  --refresh-candidates \
  --batch-size 500 \
  --max-comments 0 \
  --request-delay 0 \
  --gather-workers 120 \
  --prefetch-workers 160 \
  --max-workers 8 \
  --comment-workers 3 \
  --verbose


python hn_pilot.py --days-back 365 --max-items 0 --use-cache --cache-dir .hn_cache_1year --checkpoint-file hn_checkpoint_1year.json --refresh-candidates --batch-size 500 --max-comments 0 --request-delay 0 --gather-workers 120 --prefetch-workers 160 --max-workers 8 --comment-workers 3 --verbose

Started 9:05am Wed.


python hn_pilot.py --days-back 365 --max-items 0 --batch-size 500 --max-comments 0 --min-score 2.0 --use-cache --cache-dir .hn_cache_1year --reprocess-cached --classification-mode llm --llm-provider ollama --llm-model qwen2.5:1.5b --status-every 25 --verbose --diagnostics-file hn_diagnostics.csv --output-file hn_output.csv --summary-file hn_summary.csv


Notes:
- --max-items 0 means time-window bounded gathering (unlimited until cutoff).
- --refresh-candidates rebuilds the candidate list for this window.
- --max-comments 0 keeps runtime low and avoids expensive comment fetches.
- This run writes:
  - hn_pilot_output_YYYYMMDD-XX.csv
  - hn_pilot_diagnostics_YYYYMMDD-XX.csv
  - hn_pilot_summary_YYYYMMDD-XX.csv

Optional timing wrapper:
/usr/bin/time -p /Users/marmaladian/miniconda3/envs/patience/bin/python hn_pilot.py [same args as above]

--------------------------------------------------
2) Reprocess already cached data after logic updates
--------------------------------------------------
Use this after you change scoring, filtering, or country extraction and want to rescore quickly.

Command:
python hn_pilot.py \
  --days-back 365 \
  --max-items 0 \
  --use-cache \
  --cache-dir .hn_cache_1year \
  --checkpoint-file hn_checkpoint_1year.json \
  --reprocess-cached \
  --batch-size 500 \
  --max-comments 0 \
  --request-delay 0 \
  --gather-workers 120 \
  --prefetch-workers 160 \
  --max-workers 8 \
  --comment-workers 3 \
  --verbose

How reprocess works:
- Reuses cached candidates and cached item JSON.
- Ignores checkpoint resume and starts scoring from batch 1.
- Produces a fresh output/diagnostics/summary set.

Important:
- Do not pass --clear-cache when reprocessing.
- Keep --cache-dir and --days-back consistent with the dataset you want to reprocess.

--------------------------------------------------
3) Common variants
--------------------------------------------------
Resume an interrupted normal run:
python hn_pilot.py [your args] --resume

Clear cache and rebuild everything from scratch:
python hn_pilot.py [your args] --clear-cache --refresh-candidates

--------------------------------------------------
4) Troubleshooting
--------------------------------------------------
No visible progress:
- Keep --verbose enabled.
- Gather phase prints chunk logs with percent complete.

Reprocess appears to resume mid-run:
- Use --reprocess-cached.
- If both are set, --reprocess-cached overrides --resume.

Unexpectedly small candidate count:
- Use --refresh-candidates to rebuild candidate IDs for the requested time window.

Python check:
python -m py_compile hn_pilot.py
