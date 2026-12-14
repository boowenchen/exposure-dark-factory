# Verifier suite (stage 1)

Independent black-box pytest suite. Target: `EXPOSURE_URL` (default http://127.0.0.1:8080).
Durability checks need `EXPOSURE_RESTART_CMD` (shell command doing SIGKILL + restart).
Run: `cd stage-1/verification && EXPOSURE_URL=http://127.0.0.1:PORT python3 -m pytest -q`.
Spec-ambiguity tests are marked `ambiguous` and reported as questions, not defects.
