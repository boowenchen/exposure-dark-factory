# Verifier suite (stage 2)

Black-box pytest suite written from `/srv/df/released/stage-2/spec.md` (+ stage-1 spec). Target: `EXPOSURE_URL`
(default http://127.0.0.1:8080). Durability checks need `EXPOSURE_RESTART_CMD` (SIGKILL + restart).
Run: `cd stage-2/verification && PYTHONDONTWRITEBYTECODE=1 EXPOSURE_URL=http://127.0.0.1:PORT python3 -m pytest -q`.
Oracle self-check (no service): `python3 -m pytest -q test_oracle.py`.

## Files / requirement matrix
| Req | File | Content |
|---|---|---|
| E2 | `vers.py`, `test_oracle.py` | independent version parser/comparator for plain/wren/heron/crane, written from the spec only; hand-derived valid/invalid corpora, strictly ordered chains and same-version groups; self-checked |
| E1/E2 | `test_ecosystems.py` | ecosystem field everywhere, 422 values, same name in two ecosystems, deployment package order, versions in release/scan/advisory/range (cross-ecosystem texts), 64-char limit, uniqueness/unknown_release by order, introduced<fixed, exposure membership vs order, `/exposures?ecosystem=` |
| E4/E5 | `test_yanks_freezes.py` (next) | yank + freeze endpoints, check order, idempotency, plan effects |
| E3/E8 | `test_plans_slots.py` (next) | feasibility checker with slot sharing, yank/freeze exclusion, random model-diff, quarter loss vs updated baseline |
| E6 | `test_import_stage1.py` (next) | builds sealed stage-1 binary from `stage-1/` in a temp dir, imports its exports |
| E7 | `test_dashboard.py` (next) | Playwright, mobile + desktop screenshots |
| E9 | stage-1 suites copied unchanged (pending `archive-stage 2`) + volume burst |

Spec ambiguities are marked `ambiguous` and reported as questions, never as defects. Notable readings:
wren numeric pre-release identifiers are NEWER than alphanumeric ones (spec text, differs from semver);
crane order is `~` < end-of-run < letters < `.` < `+` (so `1.0.` == `1.0.0`).
