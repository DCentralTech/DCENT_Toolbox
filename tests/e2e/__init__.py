"""End-to-end / integration test tier for DCENT_Toolbox (Wave 9, 2026-06-02).

This tier drives REAL toolbox code paths (``core.installer.create_install_plan``
+ ``execute_install`` and the public ``cli.commands.ota.run_update_fleet``
entrypoint) against RECORDED / SYNTHETIC transport fixtures — mocked SSH /
HTTP, NO live miners. It is the integration coverage the per-module unit
tests do not provide: each test chains a complete operator flow end-to-end
(plan -> upload -> stage -> verify, or load -> plan -> execute -> observe ->
report) over a single synthetic transport, and asserts BOTH the proof-ladder
climbs on the happy path AND that every simulated mid-flow error fails closed
(no false success, original slot active).

Every test here mocks the transport seams the production code already exposes
for testability (``installer._check_ssh_port`` / ``installer._try_ssh_connect``
/ the ``install_stock_to_dcentos`` stage seam; the OTA rail's injectable
``_create_plan_fn`` / ``_execute_install_fn`` / ``_observe_fn`` factories and
``transport.http.http_get_json``). No socket, paramiko, or real network call is
ever made.
"""
