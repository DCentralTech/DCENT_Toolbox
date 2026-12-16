# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) D-Central Technologies
"""Actual Node child/pipe lifecycle regressions, without sockets or uploads.

The observer pauses only after real OS spawn/EOF. Every API boundary is
recorded before the separate fixture rescue; rescue cannot satisfy assertions.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import shutil
import sys
import time

import pytest

REAL_SPAWN = asyncio.create_subprocess_exec


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def identity(pid):
    try:
        stat = Path('/proc/{}/stat'.format(pid)).read_text()
    except FileNotFoundError:
        return None
    fields = stat[stat.rfind(')') + 2:].split()
    return {'pid': pid, 'start_ticks': fields[19], 'state': fields[0]}


async def until(predicate, seconds=15):
    end = time.monotonic() + seconds
    while not predicate():
        require(time.monotonic() < end, 'fixture observation deadline')
        await asyncio.sleep(.005)


class Observation:
    def __init__(self, spawn_gate=False, communicate_gate=False):
        self.proc = None
        self.original_identity = None
        self.spawn_gate = spawn_gate
        self.communicate_gate = communicate_gate
        self.spawned = asyncio.Event()
        self.allow_spawn_return = asyncio.Event()
        self.real_eof = asyncio.Event()
        self.allow_communicate_return = asyncio.Event()
        self.communicate_started = 0
        self.communicate_tasks = []
        self.communicate_cancelled = 0
        self.kill_calls = 0
        self.wait_returns = []
        self.events = []
        self.output = None

    def event(self, name, **data):
        self.events.append({'event': name, 'at_monotonic': time.monotonic(), **data})

    async def spawn(self, *args, **kwargs):
        proc = await REAL_SPAWN(*args, **kwargs)
        self.proc = proc
        self.original_identity = identity(proc.pid)
        self.event('actual_spawn', identity=self.original_identity)
        real_communicate = proc.communicate
        real_wait = proc.wait
        real_kill = proc.kill

        async def communicate(*args, **kwargs):
            self.communicate_started += 1
            self.communicate_tasks.append(asyncio.current_task())
            self.event('communicate_started')
            try:
                result = await real_communicate(*args, **kwargs)
            except asyncio.CancelledError:
                self.communicate_cancelled += 1
                self.event('communicate_cancelled')
                raise
            self.output = {
                'stdout_bytes': len(result[0]), 'stderr_bytes': len(result[1]),
                'stdout_sha256': hashlib.sha256(result[0]).hexdigest(),
                'stderr_sha256': hashlib.sha256(result[1]).hexdigest(),
                'stdout_at_eof': proc.stdout.at_eof(),
                'stderr_at_eof': proc.stderr.at_eof(),
                'returncode': proc.returncode,
            }
            self.event('actual_communicate_return', **self.output)
            self.real_eof.set()
            if self.communicate_gate:
                await self.allow_communicate_return.wait()
            return result

        async def wait(*args, **kwargs):
            value = await real_wait(*args, **kwargs)
            self.wait_returns.append(value)
            self.event('actual_wait_return', returncode=value)
            return value

        def kill():
            self.kill_calls += 1
            self.event('actual_kill_requested', identity=identity(proc.pid))
            return real_kill()

        proc.communicate = communicate
        proc.wait = wait
        proc.kill = kill
        self.spawned.set()
        if self.spawn_gate:
            await self.allow_spawn_return.wait()
        return proc

    def snapshot(self):
        proc = self.proc
        return {
            'original_identity': self.original_identity,
            'current_identity': identity(proc.pid) if proc else None,
            'returncode': proc.returncode if proc else None,
            'communicate_started': self.communicate_started,
            'communicate_cancelled': self.communicate_cancelled,
            'communicate_output': self.output,
            'kill_calls': self.kill_calls, 'wait_returns': self.wait_returns[:],
            'stdout_at_eof': proc.stdout.at_eof() if proc else None,
            'stderr_at_eof': proc.stderr.at_eof() if proc else None,
        }


async def outcome(task):
    try:
        return {'kind': 'return', 'value': await task}
    except asyncio.CancelledError:
        return {'kind': 'CancelledError'}
    except BaseException as error:
        return {'kind': type(error).__name__, 'message': str(error)[:512]}


async def fixture_cleanup(observation):
    """After API snapshot only: retire exact fixture child, with no tree claim."""
    proc = observation.proc
    if proc is None:
        return {'needed': False}
    current = identity(proc.pid)
    require(current is None or current['start_ticks'] == observation.original_identity['start_ticks'],
            'PID reused before fixture cleanup')
    needed = proc.returncode is None or current is not None
    # Release observer-only gates even when the product abandoned their tasks.
    observation.allow_spawn_return.set()
    observation.allow_communicate_return.set()
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    # Baseline cancellation may have cancelled communicate. Its two original
    # reader coroutines must have unwound before separate fixture drains begin.
    await asyncio.sleep(0)
    if observation.communicate_tasks:
        await asyncio.wait(observation.communicate_tasks, timeout=2)
        require(all(t.done() for t in observation.communicate_tasks),
                "original communicator not settled before fixture drain")
    if not observation.real_eof.is_set():
        await asyncio.gather(proc.stdout.read(), proc.stderr.read())
    await proc.wait()
    return {'needed': needed, 'after': observation.snapshot()}


async def case(module, label, kind, root, script, ssh):
    case_root = root / (label + '-' + kind)
    case_root.mkdir(mode=0o700)
    mode = 'ignore-term' if kind == 'hard-kill' else 'race' if kind == 'race' else ('success' if kind == 'success' else
           ('hostkey' if kind == 'hostkey' else 'flood'))
    config = case_root / 'fixture.json'
    config.write_text(json.dumps({'root': str(case_root), 'mode': mode}))
    observed = Observation(spawn_gate=kind == 'spawn-cancel',
                           communicate_gate=kind in ('repeat-cancel', 'race'))
    original_find = ssh.find_node_tool
    original_env = module._node_subprocess_env
    ssh.find_node_tool = lambda name: script if name == 'sftp_put.js' else original_find(name)
    if kind == 'missing-node':
        empty_path = case_root / 'empty-bin'
        empty_path.mkdir(mode=0o700)
        def missing_env():
            env = original_env()
            env['PATH'] = str(empty_path)
            return env
        module._node_subprocess_env = missing_env
    asyncio.create_subprocess_exec = observed.spawn
    operation = asyncio.create_task(module._node_sftp_put(
        'fixture-only', 'fixture-user', 'public-test-password',
        str(config), '/fixture-no-upload', .2 if kind == 'timeout' else 5,
    ))
    result = {'module': label, 'case': kind, 'API_timeout_arg': .2 if kind == 'timeout' else 5,
              'no_network_or_upload': True}
    try:
        if kind != 'missing-node':
            await asyncio.wait_for(observed.spawned.wait(), timeout=5)
        if kind in ('cancel', 'repeat-cancel', 'race', 'timeout', 'hard-kill'):
            result['fixture_phase_observed_monotonic'] = {}
            def actual_flood_ready():
                for marker in ('started', 'flood-complete'):
                    if marker not in result['fixture_phase_observed_monotonic'] and (case_root / (marker + '.json')).is_file():
                        result['fixture_phase_observed_monotonic'][marker] = time.monotonic()
                        observed.event('actual_fixture_' + marker + '_file_observed')
                return (case_root / 'flood-complete.json').is_file()
            await until(actual_flood_ready)
        if kind in ('cancel', 'repeat-cancel', 'spawn-cancel', 'hard-kill'):
            observed.event('first_cancel_requested')
            result['cancel_requested_monotonic'] = time.monotonic()
            operation.cancel()
        if kind == 'spawn-cancel':
            await asyncio.sleep(.05)
            result['API_pending_while_spawn_return_gated'] = not operation.done()
            observed.allow_spawn_return.set()
        if kind == 'repeat-cancel':
            if label == 'candidate':
                await asyncio.wait_for(observed.real_eof.wait(), timeout=5)
                require(not operation.done(), 'candidate returned before held actual-EOF join')
                observed.event('second_cancel_requested_after_actual_EOF')
                operation.cancel()
                await asyncio.sleep(.05)
                result['API_pending_after_second_cancel_before_gate_release'] = not operation.done()
                observed.allow_communicate_return.set()
            # Baseline has no retirement join; classify at its real API return.
        if kind == 'race':
            (case_root / 'exit-now').write_text('ordinary fixture exit gate\n')
            await asyncio.wait_for(observed.real_eof.wait(), timeout=5)
            require(observed.proc.returncode == 0, 'real child did not exit0 before race')
            require(not operation.done(), 'race did not remain pending at actual-EOF gate')
            observed.event('cancel_requested_after_actual_exit0_before_API_return')
            operation.cancel()
            observed.allow_communicate_return.set()
        api_observer = asyncio.create_task(outcome(operation))
        done, _ = await asyncio.wait([api_observer], timeout=16)
        result['outcome'] = api_observer.result() if done else {'kind': 'PendingAtObservationDeadline'}
        result['actual_API_return_observed'] = bool(done)
        result['at_API_observation_before_fixture_cleanup'] = observed.snapshot()
        if label == 'candidate':
            require(result['actual_API_return_observed'], 'candidate API did not settle within control deadline')
            expected = ('CancelledError' if kind in ('cancel', 'repeat-cancel', 'spawn-cancel', 'race', 'hard-kill')
                        else 'SSHHostKeyMismatchError' if kind == 'hostkey' else 'return')
            require(result['outcome']['kind'] == expected, 'candidate changed exception semantics')
            if expected == 'return':
                require(result['outcome']['value'] is (kind == 'success'), 'candidate changed boolean semantics')
            if observed.proc:
                at = result['at_API_observation_before_fixture_cleanup']
                require(at['returncode'] is not None and at['current_identity'] is None,
                        'candidate returned with direct child live/unreaped')
                require(at['stdout_at_eof'] and at['stderr_at_eof'], 'candidate returned before pipe EOF')
                require(at['communicate_cancelled'] == 0, 'candidate lost retained communicate')
                require(at['communicate_started'] == 1, 'candidate duplicated communicate')
                require(at['communicate_output'] is not None, 'candidate lacks real communicate result')
                require(at['wait_returns'], 'candidate lacks explicit real wait/reap')
                if kind in ('cancel', 'repeat-cancel', 'race', 'timeout', 'hard-kill'):
                    require(at['communicate_output']['stdout_bytes'] == 4 * 1024 * 1024 and
                            at['communicate_output']['stderr_bytes'] == 4 * 1024 * 1024,
                            'both real pipe floods were not drained')
                if kind == 'hard-kill':
                    require((case_root / 'term-ignored.json').is_file(),
                            'real child did not observe and ignore TERM')
                    require(at['kill_calls'] == 1 and at['returncode'] == -9,
                            'uncooperative child did not require one real KILL')
                    require(time.monotonic() - result['cancel_requested_monotonic'] >= 4.5,
                            'cleanup skipped the cooperative five-second grace')
            if kind == 'spawn-cancel':
                require(result['API_pending_while_spawn_return_gated'], 'candidate lost pending spawn ownership')
            if kind == 'repeat-cancel':
                require(result['API_pending_after_second_cancel_before_gate_release'], 'repeat cancel escaped cleanup')
            result['candidate_declared_control_passed'] = True
    except BaseException as error:
        result['control_failure'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        result['events_before_fixture_cleanup'] = observed.events[:]
        # Neither this rescue nor its EOFs can satisfy the pre-cleanup result.
        result['fixture_cleanup'] = await asyncio.wait_for(fixture_cleanup(observed), timeout=5)
        if not operation.done():
            operation.cancel()
            await asyncio.wait_for(asyncio.shield(asyncio.create_task(outcome(operation))), timeout=5)
        asyncio.create_subprocess_exec = REAL_SPAWN
        ssh.find_node_tool = original_find
        module._node_subprocess_env = original_env
        (case_root / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
    return result



@pytest.mark.skipif(not sys.platform.startswith("linux") or not Path("/proc/self/stat").is_file(),
                    reason="actual process-start identity regression requires Linux procfs")
@pytest.mark.parametrize("kind", ("success", "hostkey", "missing-node", "cancel", "repeat-cancel",
                                 "race", "spawn-cancel", "timeout", "hard-kill"))
def test_actual_node_upload_child_and_pipe_custody(kind, tmp_path):
    if kind != "missing-node" and shutil.which("node") is None:
        pytest.skip("actual Node process controls require Node")
    from dcent_toolbox.transport import ssh, ssh_session

    script = Path(__file__).parent / "fixtures" / "node_upload_lifecycle.js"
    result = asyncio.run(case(ssh_session, "candidate", kind, tmp_path, script, ssh))
    assert result["candidate_declared_control_passed"] is True
    assert result["fixture_cleanup"]["needed"] is False
