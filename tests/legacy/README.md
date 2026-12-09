# Legacy egress scripts (frozen)

These are the scripts and the unit that ran the namespaced egresses until
2.34.0~beta7: `egress-netns.sh` (AmneziaWG, TrustTunnel, WARP), `fptn-egress.sh`
(FPTN) and `shunt-egress@.service`. Step 4 of the egress-drivers plan removed
them from the package, and the driver runner (`src/scripts/egress_run.py`)
does their work now.

They stay here unchanged so the runner can still be checked against them. The
tests hold the runner's commands, bridges and fail-closed rules to what these
scripts did (`tests/test_egress_run.py`, `tests/test_egress_config.py`). Do not
edit them. A change in behaviour belongs in the runner and in its own tests.
