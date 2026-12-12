# Corrected DARPA OpTC: structure, labels and download plan

Prepared 2026-10-26 for the device-layer paper. Nothing has been downloaded yet; sizes come from reading only the
tar headers of the release (`python -m device_research.loaders.optc index`).

## Release

- Majorczyk, Pilastre, Dijoud. "A New Hope for DARPA OpTC." CSET 2025 (ACSAC 2025 workshops), HAL hal-05474126.
- Data: Recherche Data Gouv, doi:10.57745/UXCWOC, version 1.0, published 2026-01-28, CC BY 4.0, no login.
- Scripts and labels: https://gitlab.inria.fr/fmajorcz/a_new_hope_for_darpa_optc (`corrections/`, `labelling/`).
- It replaces the original FiveDirections release: the original mixes some unique identifiers (process
  object ids) and some event properties, and has no official labels. The corrected release fixes the host
  events "as much as possible" and the GitLab adds host and network labels.

## Structure

Ten uncompressed tars, one per day, 939.3 GB in total. Each tar holds one gzipped eCAR JSON-lines file per host
for that day, sorted by timestamp, in folders of 25 hosts:
`YYYY-MM-DD/AIA-XXX-YYY/AIA-XXX-YYY.ecar-YYYY-MM-DD-sysclient0ZZZ.json.gz`.

| Day | Host files | GB (compressed) | Role |
|---|---|---|---|
| 2019-09-16 | 350 | 13.44 | benign, partial first day |
| 2019-09-17 | 350 | 93.59 | benign |
| 2019-09-18 | 595 | 69.66 | benign |
| 2019-09-19 | 475 | 124.59 | benign |
| 2019-09-20 | 475 | 89.92 | benign |
| 2019-09-21 | 475 | 123.84 | benign |
| 2019-09-22 | 475 | 124.31 | benign |
| 2019-09-23 | 500 | 120.31 | scenario 1 |
| 2019-09-24 | 500 | 111.94 | scenario 2 |
| 2019-09-25 | 500 | 67.72 | scenario 3 |

625 distinct hosts appear; 225 are present on all ten days. A host-day file is 0.1 to 0.4 GB compressed (median
host total over the ten days 1.71 GB). The domain controller (DC1) has no host file in the release, although the
labels mention it.

The repository serves the tars from S3 and honours HTTP range requests, so one host-day file can be fetched by
byte range from its tar without downloading the day (`device_research/loaders/optc.py` does this).

## Events and parent links

Each line is an eCAR event: `action`, `object`, `actorID`, `objectID`, `hostname`, `pid`, `ppid`, `tid`,
`principal`, `timestamp` (local time, -04:00) and `properties`. A sample of host 0201 on Sep 23 had PROCESS,
THREAD, MODULE, FILE, REGISTRY, FLOW and TASK objects. A process creation is `object: PROCESS, action: CREATE` with `actorID` = the
creating (parent) process's object id, `objectID` = the new process's id, `pid`, `ppid`, and in `properties`:
`image_path`, `parent_image_path`, `command_line`, `user`, `sid`. So process events carry parent links both as
object ids (`actorID` -> parent's `objectID`) and as pid/ppid. The object ids are what the correction fixed.

This differs from ATLASv2 in two useful ways: parent links are not lost (Sysmon on ATLASv2 dropped the parent GUID
for 98% of h1 processes), and FLOW, FILE, REGISTRY and TASK events are present, so scheduled task and network
evidence exist as their own events.

## Labels

`labelling/host/ground_truths/` on the GitLab, separately for the original and the corrected release (use the
files with `corrected` in the name):

- `ground_truth_corrected_sc{1,2,3}_updated.csv`: one malicious process per line, `host,pid,start,end` (local
  time, end may be `Infinity`), after the authors' script added every child of a labeled process.
- `ground_truth_corrected_sc{1,2,3}_evts_sysclient0ZZZ.json.gz`: the labeled events themselves, per host.
- Network: Zeek `conn.log` lines per scenario and host under `labelling/network/`.

Labeled malicious processes per host (corrected, updated files):

| Scenario | Day | Hosts (labeled processes) |
|---|---|---|
| 1 | Sep 23 | 0201 (216), 0402 (213), 0660 (4), 0104, 0170, 0205, 0255, 0355, 0419, 0462, 0503, 0559, 0609, 0771, 0874, 0955 (2 each), 0321 (1), DC1 (1) |
| 2 | Sep 24 | 0501 (65), 0005 (25), 0974 (5), 0811 (3), 0010, 0069, 0203, 0358, 0618, 0851 (2 each), DC1 (1) |
| 3 | Sep 25 | 0051 (56), 0351 (12) |

## Recommended hosts

| Host | Why | Days present | GB (compressed) |
|---|---|---|---|
| 0201 | scenario 1 foothold (Velox H201) | 10 | 2.378 |
| 0402 | scenario 1 lateral host, 213 labeled processes | 10 | 2.205 |
| 0501 | scenario 2 foothold (Velox H501) | 8 (from Sep 18) | 1.756 |
| 0051 | scenario 3 foothold (Velox H051) | 10 | 1.936 |
| 0351 | scenario 3 second host, 12 labeled processes | 10 | 2.398 |
| **Total** | | 48 files | **10.67** |

All five have six or more benign days before their attack day, enough for leave-one-day-out calibration.
0005 has more labeled processes (25) than 0351 but appears only on the three attack days, so it has no benign
baseline. If a sixth host is wanted for scenario 1's many-host spread (2 processes each), 0170 (2.37 GB) or
0419 (2.38 GB) are typical.

Per-day sizes of the five (GB):

| Host | 09-16 | 09-17 | 09-18 | 09-19 | 09-20 | 09-21 | 09-22 | 09-23 | 09-24 | 09-25 |
|---|---|---|---|---|---|---|---|---|---|---|
| 0051 | 0.007 | 0.155 | 0.149 | 0.272 | 0.212 | 0.267 | 0.259 | 0.245 | 0.228 | 0.142 |
| 0201 | 0.076 | 0.420 | 0.217 | 0.284 | 0.211 | 0.270 | 0.278 | 0.261 | 0.229 | 0.132 |
| 0351 | 0.066 | 0.393 | 0.222 | 0.303 | 0.214 | 0.283 | 0.281 | 0.265 | 0.230 | 0.142 |
| 0402 | 0.003 | 0.239 | 0.172 | 0.302 | 0.218 | 0.302 | 0.302 | 0.283 | 0.242 | 0.140 |
| 0501 | - | - | 0.059 | 0.281 | 0.205 | 0.280 | 0.275 | 0.255 | 0.253 | 0.147 |

Sep 16 is a partial first day. "Full 9 days" in practice means Sep 17 to 25; Sep 16 adds little (0.15 GB for the
five) and can be dropped. Uncompressed size has not been measured; eCAR JSON compresses well, so plan for several
times 10.67 GB, or process the gzip streams without expanding them to disk.

## Steps (not run)

1. Set `DATA_DIR` as for ATLASv2. Check the host list in `config/research.yaml` under `optc.hosts`.
2. Index the tars (headers only, about 5,000 small range requests, roughly 30 minutes; already done once):
   `python -m device_research.loaders.optc index` -> `DATA_DIR/optc/index.csv`.
3. Print the plan: `python -m device_research.loaders.optc plan` (should total 10.67 GB in 48 files).
4. Fetch: `python -m device_research.loaders.optc fetch` -> `DATA_DIR/optc/raw/<day>/sysclient<host>.json.gz`.
   It skips files already complete, so it can be re-run after an interruption. Each file is fetched by byte
   range from that day's tar; presigned S3 links last 4 hours and are refreshed per run.
5. Labels: clone the GitLab (`git clone https://gitlab.inria.fr/fmajorcz/a_new_hope_for_darpa_optc`) into
   `DATA_DIR/optc/labels/`. Use only `labelling/host/ground_truths/*corrected*`. The repository also holds
   third-party experiment code (Flash, Kairos, PyGOD) that we do not need or run.
6. Then write the loader into the shared event shape (PROCESS/CREATE as process creations, parent from
   `actorID`), and label by (host, pid, start-end) from the corrected ground truth.

Sources: https://entrepot.recherche.data.gouv.fr/dataset.xhtml?persistentId=doi:10.57745/UXCWOC (file list,
README), https://correctedoptc.inria.fr/, https://gitlab.inria.fr/fmajorcz/a_new_hope_for_darpa_optc (READMEs,
labelling scripts, ground truth files). The release was reached through the built-in browser because the
repository's bot check blocks plain page fetches; the data endpoints themselves accept range requests.
