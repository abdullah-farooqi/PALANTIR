# Model training workspace

Offline code that turns packet captures and host telemetry into datasets and models. The backend never imports it, and
it is not part of any Docker image.

## Where things go

| What | Where | On GitHub? |
|---|---|---|
| Code, tests, settings, documentation | `ml/` | Yes |
| Feature code shared with the live system | `backend/ml_features/` | Yes |
| Raw captures, labels, intake register | `~/palantir-ml-data/` (change with `ML_DATA_DIR`) | **Never** |
| Datasets built from them | `ml/data/` (DVC versions planned) | Never the data; later the small DVC pointer files |
| The key behind the codes for names | `~/palantir-ml-data/pseudonym.key` | **Never** |
| Trained models | MLflow and the server's models folder (planned) | **Never** |

This repository is public. Raw data stays outside it so that it cannot be committed by accident. `.gitignore` also blocks
data and model files, and a test fails if one is ever tracked. Datasets use neutral ids such as `ds-0001`: no company name
may appear in code, file names or commit messages.

```
ml/
├── __init__.py          # lets this code use the production parser in backend/
├── requirements.txt
├── intake/verify.py     # checks raw captures and keeps the register
├── intake/pseudonymize.py  # codes for addresses and domains, and the guard against real ones
├── pipeline/reparse.py  # captures to feature tables
└── tests/

backend/ml_features/     # what a model sees, for training and the live system alike
├── schema.py            # names and order of every feature, and the hash a model is tied to
├── flow.py              # one connection
├── entity.py            # one host, or one service, over a time window
├── dns.py               # one parent domain over a time window
└── rows.py              # turns a parsed capture into the rows the others read

planned, created by the step that needs them:
├── contracts/           # checks on tables, features and labels
├── labeling/            # joins captures with known attacks
├── train/  eval/  export/
└── tracking/  registry/ # MLflow runs, promotion and rollback

~/palantir-ml-data/
├── raw/<name>/          # downloaded or received captures, never changed
└── register.jsonl       # one line per file: accepted or quarantined, and why
```

## Setup

Python 3.12, from the repository root:

```bash
python3 -m venv ml/.venv
ml/.venv/bin/pip install -r ml/requirements.txt
ml/.venv/bin/python -m pytest ml/tests -q
```

## Check a capture

```bash
ml/.venv/bin/python -m ml.intake.verify ~/palantir-ml-data/raw/ctu13-s1/*.pcap --dataset ds-0001 --source public
```

The exit code is 1 if any file was refused. Files are never moved or changed. Company files also need
`--agreement <reference>`. Plain, `.gz` and `.zst` captures are read; unpack `.bz2` first.

| Reason | Meaning |
|---|---|
| `empty`, `too_large`, `not_a_capture` | Wrong file |
| `cut_off` | The file stops inside a packet. Copy or download it again |
| `unreadable` | Damaged header or compression |
| `unsupported_link_type`, `no_usable_packets` | Nothing in it that the parser can decode |
| `bad_time_range` | Packet times before 2000 or in the future |

## Build a dataset

Make the key once, and keep a copy somewhere safe. Without it, new captures get other codes than the old ones.

```bash
(umask 077; openssl rand -hex 32 > ~/palantir-ml-data/pseudonym.key)
export ML_PSEUDONYM_KEY="$(cat ~/palantir-ml-data/pseudonym.key)"
ml/.venv/bin/python -m ml.pipeline.reparse --dataset ds-0001 --home 147.32.0.0/16
```

`--home` names the networks whose machines would run a collector (default: the private ranges). `--jobs 4` builds four
captures at a time. Only captures the register lists as accepted are read. A capture that is already built with the same
settings is skipped.

`ml/data/features/<dataset>/<table>/w<seconds>/<capture>.parquet` has one row per time window and:

| Table | One row is |
|---|---|
| `flow` | one connection |
| `source` | one machine that opened connections, as seen by `host` |
| `destination` | one service that was contacted, as seen by `host` |
| `dns` | one parent domain that `host` asked for |

- The first columns say which row it is (`KEYS` in `reparse.py`). They are for joining labels and splitting, never for training.
- `host` only counts traffic it sent or received, because that is all a collector on it would record.
- A window that reaches a parser limit is read again in halves. `windows_lost` in the report next to the tables must be 0.
- The unfinished window at the end of a capture is left out.
- A table with text that is not a code, dataset id, capture id or protocol is refused.

## Feature rules

- Addresses, raw port numbers, dates, ids and capture settings are never features. A model would learn the dataset, not the attack.
- If a feature keeps its name but is calculated differently, raise `VERSION` in `schema.py`. Models trained before that stop matching.
- The DNS features need whole packets.

## Datasets

| Id | Source | Licence |
|---|---|---|
| `ds-0001` | [CTU-13 scenario 1](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/), botnet traffic only | CC-BY |

The CTU-13 folders also hold real malware (`*.exe.zip`). Download only the `.pcap` and `.binetflow` files.
