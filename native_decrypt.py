# -*- coding: utf-8 -*-
"""Decrypt on the device with the two helper programs in helpers/bin, no Frida involved.

Same job as repair_worker.py (which does it with Frida): for every still-encrypted slice of the planned jobs
(ipa_repair.Job) get the decrypted bytes of its encrypted range and write them to <work>/<job id>_<slice index>.bin,
where ipa_repair.apply() picks them up.

Two helpers, both arm64 programs run as root over SSH (sources in helpers/src, see helpers/README.md):

* mremap_decrypt: asks the kernel to decrypt the range of one slice of the installed file with mremap_encrypted();
  no app is started. One call per slice. iOS 15 and earlier take any range; iOS 16 and later only a range that starts
  on a 16 KB boundary (the helper asks for model encryption there): the others fail and stay encrypted.
* memory_decrypt (any iOS that lets a root process get a task port; what iOS 16 and later need for the files file
  mapping cannot do, and what "auto" uses there for such an app): starts the app the way the
  system does, suspended, and reads the decrypted code from its memory; app extensions are started stopped at exec,
  frameworks the app did not link are loaded into it with dlopen. One call per app.

This module never imports frida.
"""

import hashlib
import os
import plistlib
import posixpath
import re
import shlex
import socket
import threading
import time
import uuid

AUTO, MREMAP, MEMORY = 'auto', 'mremap', 'memory'
CHOICES = (AUTO, MREMAP, MEMORY)
BINARIES = {MREMAP: 'mremap_decrypt', MEMORY: 'memory_decrypt'}
MEMORY_FROM_IOS = 16      # from iOS 16 on, file mapping decrypts only ranges that start on a page (see mappable)
PAGE_SIZE = 16384         # the page size of every device that runs iOS 16 (A9 and later); the helper asks the system itself
HELPER_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'helpers', 'bin')
# Where the helpers are put on the device: the first folder a helper can be run from.
REMOTE_DIRS = ('/var/tmp/ipa_extractor_helpers', '/var/mobile/Media/ipa_extractor_helpers')
STAGE_DIRS = ('/var/tmp', '/var/mobile/Media')   # where the login user uploads before root moves a file
CHUNK = 1024 * 1024
RUN_TIMEOUT = 900         # memory_decrypt has the app start and load frameworks; seconds
SLICE_TIMEOUT = 600
USAGE_STATUS = 2          # what a helper exits with when run without arguments
SFTP_TIMEOUT = 120        # seconds a file transfer may stay silent: a frozen device must not hold the tool for ever
STOP_GRACE = 1.5          # seconds a helper gets to end its child (SIGTERM) before it is killed outright


class HelperError(Exception):
    """The helper cannot be used (missing, altered, would not run): the message says why."""


def setting(value):
    return value if value in CHOICES else AUTO


def choose(value, ios_major):
    """Which helper to use: the user's choice, or for 'auto' the one that works on this iOS."""
    value = setting(value)
    if value != AUTO:
        return value
    return MEMORY if ios_major is not None and ios_major >= MEMORY_FROM_IOS else MREMAP


def auto_maps(value, ios_major):
    """True when "auto" is chosen on an iOS where file mapping works for some apps (16 and later): those whose files
    it can decrypt use it, the others the process memory (see run)."""
    return setting(value) == AUTO and ios_major is not None and ios_major >= MEMORY_FROM_IOS


def plan(value, ios_major):
    """(helper, auto) for a helper setting on an iOS version: the helper to use and whether "auto" may still turn to the
    other one for an app (see run)."""
    return choose(value, ios_major), auto_maps(value, ios_major)


def mappable(jobs):
    """Whether file mapping can decrypt every encrypted range of the jobs on iOS 16 and later: the kernel takes only a
    range that starts on a page boundary, and the blocks in front of one that does not cannot be decrypted."""
    return all((slice_.offset + slice_.cryptoff) % PAGE_SIZE == 0 for job in jobs for slice_ in job.slices)


def local_helper(method, directory=HELPER_DIR):
    """(path, sha256) of a helper's binary. The checksum only names the file on the device, nothing is compared
    with it: any binary in helpers/bin is used, so one built by somebody else works. The file must be readable."""
    path = os.path.join(directory, BINARIES[method])
    try:
        with open(path, 'rb') as handle:
            data = handle.read()
    except OSError as error:
        raise HelperError('{} cannot be read ({})'.format(path, error))
    if not data:
        raise HelperError('{} is empty'.format(path))
    return path, hashlib.sha256(data).hexdigest()


def cpu_arguments(slice_):
    """cputype and subtype as the unsigned numbers the helpers take."""
    return slice_.cpu & 0xFFFFFFFF, slice_.subtype & 0xFFFFFFFF


def same_cpu(cpu, subtype, slice_):
    """Whether a slice is the one for cpu/subtype (the capability bits of a subtype are not part of it)."""
    return (cpu & 0xFFFFFFFF) == (slice_.cpu & 0xFFFFFFFF) and (subtype & 0xFFFFFF) == (slice_.subtype & 0xFFFFFF)


class Device:
    """Runs commands on the device as root over an open paramiko connection."""

    def __init__(self, ssh, user, password):
        self.ssh = ssh
        self.user = user
        self.password = password
        self.folder = None      # where the helpers were put, once uploaded
        self.helpers = {}       # method -> path on the device

    def run(self, command, timeout=60, cancelled=None, kill=None):
        """(exit status, stdout bytes, stderr text) of a shell command run as root.

        cancelled() is asked twice a second while the command runs; once true the channel is closed, the
        processes of the helper named `kill` (its file name on the device) are stopped, and the status is -1. A command that outlasts
        `timeout` seconds raises socket.timeout.

        The channel is closed when the command is done: sshd allows about 10 open sessions per connection, and a
        channel left to the garbage collector makes the 11th command wait (10 s and more) until it is collected.
        """
        opened = []
        try:
            return self._run(command, timeout, cancelled, kill, opened)
        finally:
            for channel in opened:
                try:
                    channel.close()
                except Exception:
                    pass

    def _run(self, command, timeout, cancelled, kill, opened):
        if self.user != 'root':
            # Rootless jailbreaks log in as mobile; sudo takes the same password.
            command = "sudo -S -p '' sh -c {}".format(shlex.quote(command))
        stdin, stdout, stderr = self.ssh.exec_command(command, timeout=timeout)
        opened.append(stdout.channel)
        if self.user != 'root':
            stdin.write(self.password + '\n')
            stdin.flush()
            stdin.channel.shutdown_write()      # a wrong password must end sudo, not make it wait for another try
        # Both streams are read at once: a helper that logs a lot to stderr would otherwise block on a full window.
        errors, outputs, failures = [], [], []

        def read(stream, into):
            try:
                into.append(stream.read())
            except Exception as error:              # socket.timeout of a helper that says nothing
                failures.append(error)

        readers = [threading.Thread(target=read, args=(stderr, errors), daemon=True),
                   threading.Thread(target=read, args=(stdout, outputs), daemon=True)]
        for reader in readers:
            reader.start()
        deadline = time.monotonic() + timeout
        while any(reader.is_alive() for reader in readers):
            for reader in readers:
                reader.join(0.25)
            if cancelled is not None and cancelled():
                stdout.channel.close()
                for reader in readers:
                    reader.join(5)
                if kill:      # closing the channel does not stop a process without a terminal
                    self.stop(kill)
                return -1, b'', 'cancelled'
            if time.monotonic() > deadline + 5:
                stdout.channel.close()
                if kill:
                    self.stop(kill)
                raise socket.timeout('the command did not finish in {} seconds'.format(timeout))
        if failures:
            if kill:                # a helper that said nothing: the read timed out, the helper is still running
                self.stop(kill)
            raise failures[0]
        data = outputs[0] if outputs else b''
        error = (errors[0] if errors else b'').decode('utf-8', 'replace')
        if not stdout.channel.status_event.wait(timeout):
            raise socket.timeout('the command did not report an exit status')
        return stdout.channel.recv_exit_status(), data, error

    def stop(self, helper):
        """Stop the running processes of a helper, found by its file name (mremap_decrypt-<checksum>).

        SIGTERM first: memory_decrypt ends the app it started when it gets it. Whatever is still there after a
        moment is killed. pkill comes with procps, which not every jailbreak has: killall is the fallback. The
        bracket keeps pkill from matching its own command line.
        """
        name = shlex.quote(helper)
        pattern = shlex.quote('[' + helper[0] + ']' + helper[1:])
        try:
            self.text('pkill -f {} 2>/dev/null || killall {} 2>/dev/null; true'.format(pattern, name), timeout=20)
            time.sleep(STOP_GRACE)
            self.text('pkill -9 -f {} 2>/dev/null || killall -9 {} 2>/dev/null; true'.format(pattern, name), timeout=20)
        except Exception:           # the connection is gone: nothing left to stop from here
            pass

    def text(self, command, timeout=60):
        status, data, error = self.run(command, timeout)
        return status, data.decode('utf-8', 'replace') + error

    def ios_version(self):
        """'12.4' and the like, or '' when the device does not say."""
        status, output = self.text('sw_vers -productVersion')
        return output.strip() if status == 0 else ''

    # ------------------------------------------------------------ the helpers on the device
    def upload(self, method, directory=HELPER_DIR):
        """Put a helper on the device and return its path there.

        The file is named after its checksum and is never written over: a helper already there is used as is, a
        new version gets a new name. (Replacing a program in place can make a jailbreak kill it, or worse; some
        jailbreaks keep what they know about a file by path.) Files of other versions are deleted.
        """
        if method in self.helpers:
            return self.helpers[method]
        local, digest = local_helper(method, directory)
        name = '{}-{}'.format(BINARIES[method], digest[:12])
        size = os.path.getsize(local)
        problems = []
        for folder in ([self.folder] if self.folder else list(REMOTE_DIRS)):
            remote = posixpath.join(folder, name)
            try:
                self.text('mkdir -p {0} && chmod 755 {0}'.format(shlex.quote(folder)))
                sftp = self.ssh.open_sftp()
                sftp.get_channel().settimeout(SFTP_TIMEOUT)
                try:
                    try:
                        present = sftp.stat(remote).st_size == size
                    except OSError:
                        present = False
                    if not present:
                        # The login user (mobile on a rootless jailbreak) may not write where root runs programs
                        # from: upload where it can, then let root move the file into place and own it.
                        temporary = self._stage(sftp, local, name)
                        status, output = self.text('chown root:wheel {t} && chmod 755 {t} && mv {t} {r}'.format(
                            t=shlex.quote(temporary), r=shlex.quote(remote)))
                        if status != 0:
                            self.text('rm -f ' + shlex.quote(temporary))
                            raise OSError(output.strip() or 'mv failed')
                finally:
                    sftp.close()
                status, output = self.text('{} 2>&1 >/dev/null'.format(shlex.quote(remote)))
                if status != USAGE_STATUS:
                    raise OSError('the helper would not start ({})'.format(output.strip() or 'exit status {}'.format(status)))
            except Exception as error:
                problems.append('{}: {}'.format(folder, error))
                continue
            self.folder = folder
            self.helpers[method] = remote
            # Other versions of this helper, and the output folders of runs that were cut short.
            self.text('cd {} && for f in {}-*; do [ "$f" = {} ] || rm -f "$f"; done; rm -rf out-*'.format(
                shlex.quote(folder), BINARIES[method], shlex.quote(name)))
            return remote
        raise HelperError('cannot run {} on the device ({})'.format(BINARIES[method], '; '.join(problems)))

    @staticmethod
    def _stage(sftp, local, name):
        """Upload a file under a name nothing else has, to the first folder the login user can write to."""
        problem = None
        for folder in STAGE_DIRS:
            temporary = '{}/{}.{}.part'.format(folder, name, uuid.uuid4().hex[:8])
            try:
                sftp.put(local, temporary)
                return temporary
            except OSError as error:
                problem = error
        raise OSError(problem or 'no folder to upload to')

    def scratch(self):
        """A new empty folder on the device for helper output; remove it with remove()."""
        folder = posixpath.join(self.folder or REMOTE_DIRS[0], 'out-' + uuid.uuid4().hex[:10])
        self.text('mkdir -p {0} && chmod 755 {0}'.format(shlex.quote(folder)))
        return folder

    def remove(self, folder):
        self.text('rm -rf ' + shlex.quote(folder), timeout=120)


# ---------------------------------------------------------------- mremap_decrypt
def run_mremap(device, jobs, work, report, cancelled=lambda: False):
    """Decrypt every slice of the jobs with mremap_decrypt, one call each.

    report(job, index, error) is called for every slice: error None when work/<id>_<index>.bin was written.
    """
    helper = device.upload(MREMAP)
    for job in jobs:
        # 64-bit slices first: on iOS 8 the original path of a file serves one cputype only (the first to ask),
        # and the 64-bit one is what a 64-bit device runs.
        order = sorted(range(len(job.slices)), key=lambda i: not job.slices[i].cpu & 0x01000000)
        for index in order:
            if cancelled():
                return
            slice_ = job.slices[index]
            error = None
            data = b''
            try:
                path = job.slice_paths.get(index, job.device_path)
                status, data, error = _mremap_call(device, helper, path, slice_, cancelled)
                if status != 0 and '(errno 12)' in error and path != job.device_path:
                    # Some files (some app extensions) cannot be decrypted from a private copy but can from
                    # where they are installed.
                    status, data, error = _mremap_call(device, helper, job.device_path, slice_, cancelled)
                if status == 0 and len(data) != slice_.cryptsize:
                    status, error = 1, 'the helper returned {} of {} bytes'.format(len(data), slice_.cryptsize)
                if status != 0:
                    report(job, index, error.strip() or 'exit status {}'.format(status))
                    continue
                with open(os.path.join(work, '{}_{}.bin'.format(job.id, index)), 'wb') as handle:
                    handle.write(data)
            except Exception as exception:
                report(job, index, str(exception) or type(exception).__name__)
                continue
            report(job, index, None)


def _mremap_call(device, helper, path, slice_, cancelled=None):
    cpu, subtype = cpu_arguments(slice_)
    command = '{} {} {} {} {} {} {} {} -'.format(shlex.quote(helper), shlex.quote(path), slice_.offset, slice_.cryptoff,
                                                  slice_.cryptsize, slice_.cryptid, cpu, subtype)
    return device.run(command, timeout=SLICE_TIMEOUT, cancelled=cancelled, kill=posixpath.basename(helper))


# ---------------------------------------------------------------- memory_decrypt
def parse_output(text):
    """{path inside the app: [(cputype, subtype, cryptoff, cryptsize)]} and {path: failure text} from the helper's
    standard output (one line per image: OK/FAIL/SKIP, tab separated)."""
    done, failed = {}, {}
    for line in text.splitlines():
        parts = line.rstrip('\r').split('\t')
        if parts[0] == 'OK' and len(parts) == 6:
            try:
                cpu, subtype, cryptoff, cryptsize = (int(part) for part in parts[2:6])
            except ValueError:
                continue
            done.setdefault(parts[1], []).append((cpu & 0xFFFFFFFF, subtype, cryptoff, cryptsize))
        elif parts[0] == 'FAIL' and len(parts) >= 3:
            failed[parts[1]] = parts[2]
    return done, failed


def app_executable(sftp, app_path):
    """CFBundleExecutable of the .app on the device."""
    with sftp.open(posixpath.join(app_path, 'Info.plist')) as handle:
        info = plistlib.loads(handle.read())
    name = info.get('CFBundleExecutable')
    if not name:
        raise HelperError('Info.plist of the app names no executable')
    return name


def run_memory(device, bundle, app_path, jobs, work, report, log=lambda text: None, cancelled=lambda: False):
    """Decrypt the jobs' slices with memory_decrypt: one call for the whole app and its extensions.

    report(job, index, error) is called for every slice, like run_mremap().
    """
    helper = device.upload(MEMORY)
    sftp = device.ssh.open_sftp()
    sftp.get_channel().settimeout(SFTP_TIMEOUT)
    out = None
    try:
        executable = posixpath.join(app_path, app_executable(sftp, app_path))
        out = device.scratch()
        command = '{} dump --ranges --bundle-id {} {} {} {}'.format(shlex.quote(helper), shlex.quote(bundle),
                                                                   shlex.quote(executable), shlex.quote(app_path),
                                                                   shlex.quote(out))
        status, data, error = device.run(command, timeout=RUN_TIMEOUT, cancelled=cancelled, kill=posixpath.basename(helper))
        text = data.decode('utf-8', 'replace')
        for line in error.splitlines():
            if line.startswith('# '):
                log(line[2:])
        done, failed = parse_output(text)
        # The helper notes it when the process it started is gone before its frameworks were read.
        exited = 'task_info failed' in error or 'inject: task_threads failed' in error
        if status != 0 and not done:
            lines = [line for line in error.strip().splitlines() if line.strip()]
            reason = failed.get('-') or (lines[-1] if lines else 'exit status {}'.format(status))
            for job in jobs:
                for index in range(len(job.slices)):
                    report(job, index, reason)
            return
        prefix = app_path.rstrip('/') + '/'
        for job in jobs:
            rel = job.device_path[len(prefix):] if job.device_path.startswith(prefix) else job.device_path
            for index, slice_ in enumerate(job.slices):
                if cancelled():
                    return
                match = next((entry for entry in done.get(rel, ())
                              if same_cpu(entry[0], entry[1], slice_) and entry[2] == slice_.cryptoff
                              and entry[3] == slice_.cryptsize), None)
                if match is None:
                    reason = failed.get(rel) or ('this architecture was not loaded' if rel in done else
                                                 'the app exited while it was starting, so the file was never loaded'
                                                 if exited else 'the helper did not load the file')
                    report(job, index, reason)
                    continue
                try:
                    with sftp.open(posixpath.join(out, rel + '.range'), 'rb') as handle:
                        handle.prefetch()
                        data = handle.read()
                    if len(data) != slice_.cryptsize:
                        raise OSError('read {} of {} bytes'.format(len(data), slice_.cryptsize))
                    with open(os.path.join(work, '{}_{}.bin'.format(job.id, index)), 'wb') as handle:
                        handle.write(data)
                except Exception as exception:
                    report(job, index, str(exception) or type(exception).__name__)
                    continue
                report(job, index, None)
    finally:
        sftp.close()
        if out:
            device.remove(out)


def run(device, method, bundle, app_path, jobs, work, report, log=lambda text: None, cancelled=lambda: False,
        auto=False):
    """Decrypt jobs with the chosen helper (MREMAP or MEMORY).

    auto (the user left the choice to the program, on iOS 16 or later): an app whose files file mapping can all decrypt
    is mapped, so that it is not started; any other app is read from its memory. A helper the user picked is never
    replaced by the other one."""
    if auto and method == MEMORY and jobs and mappable(jobs):
        try:
            local_helper(MREMAP)
        except HelperError:
            pass
        else:
            method = MREMAP
    if method == MREMAP:
        run_mremap(device, jobs, work, report, cancelled)
    else:
        run_memory(device, bundle, app_path, jobs, work, report, log, cancelled)


def ios_major(version):
    """16 for '16.1.2' or 'iPhone OS 16.1.2', None when there is no version."""
    match = re.search(r'(\d+)(?:\.\d+)*\s*$', version or '')
    return int(match.group(1)) if match else None
