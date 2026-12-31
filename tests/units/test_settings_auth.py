"""Credential policy and settings are observable before any remote execution."""

import getpass
import json
import sys
import warnings
from types import SimpleNamespace

import httpx
import keyring
import pytest
from skelet import Storage
from throng import throng
from throng.errors import ThrongError

import mutacomp.auth
from mutacomp import MutacompManager, Settings
from mutacomp.auth import Credentials, validate_token
from mutacomp.errors import (
    AuthenticationCancelledError,
    InvalidTokenError,
    KeyringError,
    MissingTokenError,
    NonInteractiveError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
)


def test_settings_defaults_and_skelet_sources(tmp_path, monkeypatch):
    """Use fresh skelet sources with environment priority over ordinary files."""
    assert issubclass(Settings, Storage)
    defaults = Settings()
    assert (defaults.cpu, defaults.ram, defaults.disk, defaults.command_timeout) == (1.0, 0.5, 1.0, 3600)
    assert defaults.image == 'ubuntu'
    assert defaults.python == '/usr/bin/python3'
    assert defaults.api_url == 'https://api.mutating.tech/v1'
    assert defaults.ask_for_token is False
    assert defaults.shell is False
    assert defaults.provisioning_timeout == 600
    assert defaults.transfer_timeout == 600
    assert defaults.cwd == '.'
    assert defaults.env == {}
    assert (
        defaults.request_timeout, defaults.poll_interval, defaults.operation_timeout,
        defaults.cancellation_timeout, defaults.renew_interval, defaults.retry_attempts,
        defaults.retry_backoff, defaults.max_artifact_bytes, defaults.max_response_bytes,
    ) == (10.0, 0.2, 300.0, 40.0, 60.0, 3, 0.1, None, 16 * 1024 ** 2)
    assert defaults.api_url == 'https://api.mutating.tech/v1'
    assert defaults.ask_for_token is False
    (tmp_path / 'pyproject.toml').write_text('[tool.mutacomp]\ncpu = 2.0\ncommand_timeout = 7200\npython = "/opt/pyproject-python"\n')
    (tmp_path / 'mutacomp.toml').write_text('cpu = 3.0\n')
    assert Settings().cpu == 3.0
    assert Settings().python == '/opt/pyproject-python'
    monkeypatch.setenv('MUTACOMP_CPU', '4.0')
    assert Settings().cpu == 4.0
    monkeypatch.setenv('MUTACOMP_CPU', '5.0')
    assert Settings().cpu == 5.0
    assert Settings(cpu=6.0).cpu == 6.0
    monkeypatch.setenv('MUTACOMP_PYTHON', '/opt/env-python')
    assert Settings().python == '/opt/env-python'
    assert Settings(python='/opt/explicit-python').python == '/opt/explicit-python'


@pytest.mark.parametrize(('field', 'value'), [
    ('cpu', 0.0), ('cpu', float('nan')), ('cpu', 1001.0), ('cpu', 0.0001), ('cpu', True),
    ('ram', -1.0), ('ram', True), ('ram', 2 ** 30 + 1), ('disk', float('inf')), ('disk', True), ('disk', 2 ** 30 + 1),
    ('transfer_timeout', 0), ('transfer_timeout', 86401), ('transfer_timeout', True),
    ('provisioning_timeout', 0), ('provisioning_timeout', 86401), ('provisioning_timeout', True),
    ('command_timeout', 0), ('command_timeout', 86401), ('command_timeout', True),
    ('poll_interval', 0.0), ('poll_interval', True),
    ('operation_timeout', -1.0), ('operation_timeout', True), ('operation_timeout', 86400.001),
    ('cancellation_timeout', True), ('cancellation_timeout', 86400.001),
    ('renew_interval', True), ('renew_interval', 86400.001),
    ('request_timeout', float('inf')), ('request_timeout', True), ('request_timeout', 86400.001),
    ('poll_interval', 86400.001),
    ('retry_attempts', 0), ('retry_attempts', 11), ('retry_attempts', True),
    ('retry_backoff', -1.0), ('retry_backoff', True), ('retry_backoff', 10.0001),
    ('max_artifact_bytes', 0), ('max_artifact_bytes', -1), ('max_artifact_bytes', True),
    ('max_response_bytes', 0), ('max_response_bytes', -1), ('max_response_bytes', True),
    ('ram', 0), ('disk', 0),
    ('cwd', ''), ('cwd', '../outside'), ('cwd', 'a/../b'), ('cwd', '/absolute'), ('cwd', 'a\\b'), ('cwd', 'a:b'), ('cwd', 'a\0b'), ('cwd', 'a' * 1025),
    ('env', {'bad=name': 'x'}), ('env', {'A': 1}), ('env', {'': 'value'}), ('env', {'A\0': 'value'}),
    ('env', {'A': 'x\0y'}), ('env', {'K' * 201: 'value'}), ('env', {'K': 'v' * 8193}),
    ('env', {f'K{index}': 'value' for index in range(101)}),
    ('cwd', 1), ('image', 1), ('image', '   '), ('image', 'x' * 301),
    ('python', 1), ('python', ''), ('python', 'python3'), ('python', 'bin/python3'),
    ('python', ' /usr/bin/python3'), ('python', '/usr/bin/python3\0x'), ('python', '/' + 'x' * 1024),
    ('api_url', 'file:///tmp/api'), ('api_url', 'ftp://api.invalid/v1'), ('api_url', 'ws://api.invalid/v1'),
    ('api_url', 'http://host:0/v1'), ('api_url', 'https:///v1'), ('api_url', 'https://api.invalid/a b/v1'),
    ('api_url', 'https://user@host/v1'), ('api_url', 'https://:pass@host/v1'),
    ('api_url', 'https://user:password@example.com/v1'), ('api_url', 'https://host/v1?token=secret'),
])
def test_settings_reject_invalid_values(field, value):
    """Reject values before they produce invalid requests or unbounded waits."""
    with pytest.raises((TypeError, ValueError)):
        Settings(**{field: value})


def test_settings_accept_valid_boundaries():
    values = {
        'cpu': 1000.0, 'ram': 1 / 1024 ** 3, 'disk': 2 ** 30, 'command_timeout': 86400,
        'request_timeout': 86400, 'poll_interval': 86400, 'operation_timeout': 86400,
        'cancellation_timeout': 86400, 'renew_interval': 86400, 'retry_attempts': 10, 'retry_backoff': 10.0,
        'image': 'x' * 300, 'cwd': 'a' * 1024, 'python': '/' + 'p' * 1023,
    }
    settings = Settings(**values)
    assert {field: getattr(settings, field) for field in values} == values
    assert Settings(cpu=0.001).cpu == 0.001
    assert Settings(cwd='dir..name').cwd == 'dir..name'
    assert Settings(cwd='sub/dir').cwd == 'sub/dir'
    assert Settings(cwd='./sub/dir').cwd == './sub/dir'
    env_max = {f'K{index:03d}': 'v' for index in range(100)}
    assert Settings(env=env_max).env == env_max
    key_max = {'K' * 200: 'v'}
    assert Settings(env=key_max).env == key_max
    value_max = {'K': 'v' * 8192}
    assert Settings(env=value_max).env == value_max


def test_settings_assignment_rejects_non_string_environment():
    settings = Settings()
    with pytest.raises((TypeError, ValueError)):
        settings.env = {'A': 1}


def test_settings_repr_and_errors_hide_sensitive_fields():
    settings = Settings(api_url='https://secret-host.invalid/v1', env={'SECRET': 'top-secret'})
    rendered = repr(settings)
    assert 'api_url=***' in rendered
    assert 'env=***' in rendered
    assert 'secret-host' not in rendered
    assert 'top-secret' not in rendered
    with pytest.raises(ValueError, match='env') as caught:
        settings.env = {'SECRET': 'top-secret', 'A': 1}
    assert 'top-secret' not in str(caught.value)


def test_mutacomp_plugin_is_registered_uniquely():
    """A duplicate mutacomp registration must remain rejected by the plugin contract."""
    import mutacomp.plugin  # noqa: F401,PLC0415 - installing the module registers its slot plugin.

    registered = throng.plugins.plugins_by_requested_names['mutacomp']
    assert len(registered) == 1
    assert registered[0].unique is True


def test_manager_construction_and_read_do_not_resolve_credentials(clean_environment, tmp_path, api_stub):
    """Installing the plugin cannot prevent other throng managers from being constructed."""
    manager = MutacompManager(tmp_path)
    assert manager.read()
    assert not clean_environment.reads
    assert not api_stub.requests
    with pytest.raises(MissingTokenError) as caught:
        manager.get(b'state')
    assert isinstance(caught.value, ThrongError)
    assert not api_stub.requests


def test_manager_declares_the_remote_system_python():
    """Throng consumers must receive the interpreter that exists inside the isolate, not the local one."""
    assert MutacompManager().get_python() == '/usr/bin/python3'


def test_manager_python_declaration_follows_the_setting(tmp_path):
    """The declared interpreter follows the python setting rather than a fixed constant."""
    manager = MutacompManager(tmp_path, settings=Settings(python='/opt/custom/python3'))
    assert manager.get_python() == '/opt/custom/python3'


@pytest.mark.parametrize('token', ['!', '~', '!~', 'valid-token'])
def test_valid_token_printable_ascii_boundaries(token):
    assert validate_token(token) == token


@pytest.mark.parametrize('token', ['\x00', '\x1f', chr(32), chr(127), 'bad\ntoken', ''])
def test_invalid_token_control_and_whitespace_boundaries(token):
    with pytest.raises(InvalidTokenError):
        validate_token(token)


@pytest.mark.parametrize('case', [
    ('', False), (' ', False), ('bad token', False), ('bad\ntoken', False), ('', True),
])
@pytest.mark.parametrize('source', ['environment', 'keyring'])
def test_invalid_credential_never_falls_back(case, source, monkeypatch, clean_environment, api_stub):
    """Prevent sending malformed saved tokens or replacing an authoritative invalid credential."""
    value, ask_for_token = case
    slot = ('mutacomp:https://api.mutating.tech/v1', 'MUTACOMP_TOKEN')
    clean_environment.values[slot] = value if source == 'keyring' else 'stored-valid'
    if source == 'environment':
        monkeypatch.setenv('MUTACOMP_TOKEN', value)
    with pytest.raises(InvalidTokenError):
        MutacompManager(settings=Settings(ask_for_token=ask_for_token)).get(b'state')
    assert clean_environment.reads == ([slot] if source == 'keyring' else [])
    assert not api_stub.requests


@pytest.mark.parametrize(('status', 'error'), [(401, InvalidTokenError), (403, PermissionDeniedError)])
def test_rejected_environment_token_is_not_replaced(status, error, monkeypatch, api_stub, clean_environment):
    """A server denial neither reads keyring nor uploads state or prompts."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'rejected')
    api_stub.routes['GET', '/v1/auth/check'] = lambda _request: httpx.Response(status)
    with pytest.raises(error):
        MutacompManager(settings=Settings(ask_for_token=True)).get(b'state')
    assert not clean_environment.reads
    assert len(api_stub.requests) == 1


def test_keyring_credential_is_namespaced_by_server(api_stub, clean_environment):
    """A second API endpoint cannot accidentally use the first endpoint's saved credential."""
    clean_environment.values['mutacomp:https://api.mutating.tech/v1', 'MUTACOMP_TOKEN'] = 'stored'
    manager = MutacompManager()
    isolate = manager.get(b'state')
    isolate.kill()
    assert api_stub.requests[0].headers['Authorization'] == 'Bearer stored'
    with pytest.raises(MissingTokenError):
        MutacompManager(settings=Settings(api_url='http://localhost:1234/v1')).get(b'state')


@pytest.mark.parametrize('location', ['get', 'set'])
@pytest.mark.usefixtures('api_stub', 'terminal')
def test_keyring_failure_is_not_treated_as_a_missing_secret(location, monkeypatch, capsys):
    """Prevent vault failures from triggering replacement or falsely thanking for a failed save."""
    def fail(*_args):
        raise keyring.errors.KeyringError('private backend data')
    if location == 'get':
        monkeypatch.setattr(keyring, 'get_password', fail)
        action = lambda: MutacompManager(settings=Settings(ask_for_token=True)).get(b'state')
    else:
        monkeypatch.setattr(keyring, 'set_password', fail)
        monkeypatch.setattr(getpass, 'getpass', lambda _prompt: 'new-token')
        action = MutacompManager().init
    with pytest.raises(KeyringError) as caught:
        action()
    assert 'private backend data' not in str(caught.value)
    assert 'Thank you' not in capsys.readouterr().out


@pytest.mark.usefixtures('terminal')
def test_init_retries_empty_and_rejected_values_then_saves_once(api_stub, monkeypatch, clean_environment, capsys):
    """Prevent malformed CLI input from reaching HTTP or being saved before read+execute validation."""
    values = iter(['', ' ', 'bad token', 'bad\ntoken', 'rejected', 'limited', 'accepted'])
    monkeypatch.setattr(getpass, 'getpass', lambda _prompt: next(values))
    def check(request):
        assert request.headers['Authorization'] in ('Bearer rejected', 'Bearer limited', 'Bearer accepted')
        token = request.headers['Authorization'].split()[1]
        status = {'rejected': 401, 'limited': 403}.get(token, 200)
        return httpx.Response(status, json={'valid': True, 'scopes': ['read', 'execute']})
    api_stub.routes['GET', '/v1/auth/check'] = check
    MutacompManager().init()
    assert clean_environment.writes == [('mutacomp:https://api.mutating.tech/v1', 'MUTACOMP_TOKEN', 'accepted')]
    assert len(api_stub.clients) == 3
    assert all(client.is_closed for client in api_stub.clients)
    text = capsys.readouterr().out
    assert text.count('Token is empty') == 2
    assert text.count('Thank you') == 1
    assert 'accepted' not in text
    assert 'already exists' not in text
    assert 'MUTACOMP_TOKEN keeps priority' not in text


@pytest.mark.parametrize('source', ['environment', 'keyring'])
@pytest.mark.parametrize('interruption', [EOFError, KeyboardInterrupt])
@pytest.mark.usefixtures('terminal', 'api_stub')
def test_existing_credential_notice_and_cancellation_leave_secret_intact(source, interruption, monkeypatch, clean_environment, capsys):
    """Explicit init offers replacement while cancellation keeps the original credential."""
    slot = ('mutacomp:https://api.mutating.tech/v1', 'MUTACOMP_TOKEN')
    clean_environment.values[slot] = 'stored-old'
    if source == 'environment':
        monkeypatch.setenv('MUTACOMP_TOKEN', 'environment-old')
    def abort(_prompt):
        raise interruption
    monkeypatch.setattr(getpass, 'getpass', abort)
    with pytest.raises(AuthenticationCancelledError):
        MutacompManager().init()
    assert clean_environment.values[slot] == 'stored-old'
    assert not clean_environment.writes
    text = capsys.readouterr().out
    assert source in text
    assert 'already exists' in text
    assert 'Ctrl+C' in text
    assert ('MUTACOMP_TOKEN keeps priority' in text) is (source == 'environment')
    assert 'stored-old' not in text
    assert 'environment-old' not in text


@pytest.mark.usefixtures('terminal')
def test_init_overwrites_keyring_but_environment_stays_authoritative(api_stub, monkeypatch, clean_environment, capsys):
    """Replacing the saved token does not override the process environment."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'environment-token')
    monkeypatch.setattr(getpass, 'getpass', lambda _prompt: 'stored-new')
    manager = MutacompManager()
    manager.init()
    isolate = manager.get(b'state')
    isolate.kill()
    assert clean_environment.writes[-1][2] == 'stored-new'
    assert all(r.headers['Authorization'] == 'Bearer environment-token' for r in api_stub.requests[1:])
    assert 'MUTACOMP_TOKEN' in capsys.readouterr().out


@pytest.mark.usefixtures('terminal', 'api_stub')
def test_automatic_prompt_calls_manager_init(monkeypatch, clean_environment):
    """The automatic and explicit CLI paths share the manager's one dialog entrypoint."""
    monkeypatch.setattr(getpass, 'getpass', lambda _prompt: 'new-token')
    calls = []
    original = MutacompManager.init
    def init(self):
        calls.append(self)
        original(self)
    monkeypatch.setattr(MutacompManager, 'init', init)
    manager = MutacompManager(settings=Settings(ask_for_token=True))
    isolate = manager.get(b'state')
    isolate.kill()
    assert calls == [manager]
    assert len(clean_environment.writes) == 1


@pytest.mark.parametrize('mode', ['no_terminal', 'getpass_warning'])
@pytest.mark.usefixtures('api_stub', 'terminal')
def test_init_refuses_any_echoing_fallback(mode, monkeypatch):
    """A missing secure terminal must never fall back to an echoed password read."""
    if mode == 'no_terminal':
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
    else:
        def warn(_prompt):
            warnings.warn('echo', getpass.GetPassWarning, stacklevel=1)
            return 'secret'
        monkeypatch.setattr(getpass, 'getpass', warn)
    with pytest.raises(NonInteractiveError):
        MutacompManager().init()


@pytest.mark.parametrize('stream', ['stdin', 'stderr'])
def test_init_reports_a_missing_terminal_stream_as_noninteractive(stream, monkeypatch):
    """A closed or detached standard stream must not escape as an attribute error."""
    terminal = SimpleNamespace(
        stdin=SimpleNamespace(isatty=lambda: True),
        stderr=SimpleNamespace(isatty=lambda: True),
        stdout=SimpleNamespace(write=lambda _value: None),
    )
    setattr(terminal, stream, None)
    monkeypatch.setattr(mutacomp.auth, 'sys', terminal)
    def forbidden_prompt(_prompt):
        raise AssertionError('getpass must not be called without a terminal')
    monkeypatch.setattr(getpass, 'getpass', forbidden_prompt)
    with pytest.raises(NonInteractiveError, match='A terminal with hidden input is required'):
        MutacompManager().init()


@pytest.mark.parametrize('stream', ['stdin', 'stderr'])
@pytest.mark.parametrize('failure', [AttributeError('detached'), OSError('closed'), TypeError('not callable'), ValueError('closed')])
def test_init_reports_an_unusable_terminal_as_noninteractive(stream, failure, monkeypatch):
    """Terminal probe failures must use the documented non-interactive path."""
    def broken():
        raise failure

    terminal = SimpleNamespace(
        stdin=SimpleNamespace(isatty=lambda: True),
        stderr=SimpleNamespace(isatty=lambda: True),
        stdout=SimpleNamespace(write=lambda _value: None),
    )
    setattr(terminal, stream, SimpleNamespace(isatty=broken))
    monkeypatch.setattr(mutacomp.auth, 'sys', terminal)
    def forbidden_prompt(_prompt):
        raise AssertionError('getpass must not be called without a terminal')
    monkeypatch.setattr(getpass, 'getpass', forbidden_prompt)
    with pytest.raises(NonInteractiveError, match='A terminal with hidden input is required'):
        MutacompManager().init()


@pytest.mark.usefixtures('api_stub')
def test_init_survives_a_broken_stdout(monkeypatch, clean_environment):
    """Credential notices must not fail initialization when their terminal pipe closes."""
    class Broken:
        def write(self, _text):
            raise BrokenPipeError

        def fileno(self):
            raise ValueError

    monkeypatch.setattr(mutacomp.auth, 'sys', SimpleNamespace(
        stdin=SimpleNamespace(isatty=lambda: True),
        stderr=SimpleNamespace(isatty=lambda: True),
        stdout=Broken(),
    ))
    monkeypatch.setattr(getpass, 'getpass', lambda _prompt: 'new-token')
    MutacompManager().init()
    assert clean_environment.writes[-1][2] == 'new-token'


def test_keyring_service_normalizes_a_trailing_slash():
    assert Credentials(Settings(api_url='https://api.example/v1/')).service == 'mutacomp:https://api.example/v1'


def test_auth_check_accepts_additional_permissions(configured, api_stub):
    api_stub.routes['GET', '/v1/auth/check'] = lambda _request: httpx.Response(
        200, json={'valid': True, 'scopes': ['admin', 'read', 'execute']},
    )
    isolate = configured.get(b'state')
    try:
        assert api_stub.isolate_id in isolate.get_id()
    finally:
        isolate.kill()


@pytest.mark.usefixtures('terminal')
@pytest.mark.parametrize('state', [None, b'state'])
@pytest.mark.parametrize('status', [503, 200])
def test_validation_does_not_restart_interactive_login(state, status, api_stub, monkeypatch, clean_environment):
    """A failed first login must reach the caller without another prompt from the allocation retry loop."""
    prompts = []
    monkeypatch.setattr(getpass, 'getpass', lambda prompt: prompts.append(prompt) or 'candidate')
    api_stub.routes['GET', '/v1/auth/check'] = lambda _: httpx.Response(status, content=b'invalid json')
    manager = MutacompManager(settings=Settings(ask_for_token=True, retry_attempts=1))
    with pytest.raises(ServerUnavailableError if status == 503 else ProtocolError):
        manager.run('work', state=state, infrastructure_retries=1)
    assert len(prompts) == len(api_stub.requests) == 1
    assert not clean_environment.writes


@pytest.mark.parametrize('failure', ['network', 'unavailable', 'malformed', 'wrong_scopes', 'deep_json', 'interrupted'])
@pytest.mark.usefixtures('terminal')
def test_init_does_not_save_or_thank_on_unconfirmed_validation(failure, api_stub, monkeypatch, clean_environment, capsys):
    """Prevent saving unconfirmed tokens or leaking their HTTP client on validation failure or Ctrl+C."""
    monkeypatch.setattr(getpass, 'getpass', lambda _prompt: 'candidate')
    def check(request):
        if failure == 'interrupted':
            raise KeyboardInterrupt
        if failure == 'network':
            raise httpx.ConnectError('candidate', request=request)
        if failure == 'unavailable':
            return httpx.Response(503)
        if failure == 'wrong_scopes':
            return httpx.Response(200, json={'valid': True, 'scopes': ['read']})
        if failure == 'deep_json':
            return httpx.Response(200, content=b'[' * 10000 + b'0' + b']' * 10000)
        return httpx.Response(200, content=b'invalid json')
    api_stub.routes['GET', '/v1/auth/check'] = check
    with pytest.raises(KeyboardInterrupt if failure == 'interrupted' else (ServerUnavailableError, ProtocolError)):
        MutacompManager(settings=Settings(retry_backoff=0.0)).init()
    assert len(api_stub.clients) == 1
    assert api_stub.clients[0].is_closed
    assert not clean_environment.writes
    assert 'Thank you' not in capsys.readouterr().out


@pytest.mark.usefixtures('api_stub')
def test_token_is_never_loaded_from_ordinary_config_files(tmp_path):
    """Token acquisition remains env then keyring even when ordinary settings contain a token key."""
    (tmp_path / 'mutacomp.json').write_text(json.dumps({'token': 'config-secret'}))
    with pytest.raises(MissingTokenError):
        MutacompManager().get(b'state')


def test_status_reports_missing_credentials_without_prompt(api_stub):
    """Status probes the server even when authentication has not been configured."""
    status = MutacompManager(settings=Settings(ask_for_token=True)).status()
    assert status.server_connected
    assert status.server_ready
    assert not status.token_available
    assert status.token_valid is None
    assert [r.url.path for r in api_stub.requests] == ['/health/ready']
    assert 'Authorization' not in api_stub.requests[0].headers
    assert len(api_stub.clients) == 1
    assert api_stub.clients[0].is_closed


@pytest.mark.parametrize(('code', 'valid'), [(200, True), (401, False), (403, False), (503, None)])
def test_status_distinguishes_invalid_credentials_from_unknown_validity(code, valid, configured, api_stub):
    """Protect validity diagnostics and close each probe before moving to the next phase."""
    def check(_request):
        assert api_stub.clients[0].is_closed
        return httpx.Response(code, json={'valid': True, 'scopes': ['read', 'execute']})
    api_stub.routes['GET', '/v1/auth/check'] = check
    status = configured.status()
    assert status.token_available
    assert status.token_source == 'environment'
    assert status.token_valid is valid
    assert status.server_connected
    assert len(api_stub.clients) == 2
    assert all(client.is_closed for client in api_stub.clients)


def test_status_distinguishes_connectivity_from_server_readiness(configured, api_stub):
    """A 503 health response proves a connection but not server readiness."""
    api_stub.routes['GET', '/health/ready'] = lambda _request: httpx.Response(503)
    status = configured.status()
    assert status.server_connected
    assert not status.server_ready
    assert status.token_valid is True


@pytest.mark.parametrize('health_status', ['draining', 'not_ready', 'ready-soon'])
def test_status_requires_an_explicitly_ready_health_payload(health_status, configured, api_stub):
    """A reachable health endpoint is ready only for the exact documented status."""
    api_stub.routes['GET', '/health/ready'] = lambda _request: httpx.Response(200, json={'status': health_status})
    status = configured.status()
    assert status.server_connected
    assert not status.server_ready
    assert status.token_valid is True


@pytest.mark.parametrize('source', ['environment', 'file', 'argument'])
def test_numeric_settings_accept_integer_and_fractional_values(source, tmp_path, monkeypatch):
    """CPU, GiB resources and intervals accept ordinary integer and fractional numbers."""
    values = {
        'cpu': 2, 'ram': 1.5, 'disk': 3, 'request_timeout': 5, 'poll_interval': 0.25,
        'operation_timeout': 30.5, 'cancellation_timeout': 5.5, 'renew_interval': 20.5, 'retry_backoff': 0.01,
    }
    if source == 'environment':
        for name, value in values.items():
            monkeypatch.setenv('MUTACOMP_' + name.upper(), str(value))
        settings = Settings()
    elif source == 'file':
        (tmp_path / 'mutacomp.json').write_text(json.dumps(values))
        settings = Settings()
    else:
        settings = Settings(**values)
    assert {name: getattr(settings, name) for name in values} == values


@pytest.mark.parametrize('health', ['network', 'invalid_json', 'deep_json'])
@pytest.mark.parametrize('authentication', ['accepted', 'unavailable', 'absent'])
def test_status_reports_health_transport_and_protocol_errors(health, authentication, configured, api_stub, monkeypatch):
    """Protect connectivity diagnostics from transport, protocol and JSON recursion failures."""
    def failure(request):
        if health == 'network':
            raise httpx.ConnectError('private details', request=request)
        if health == 'deep_json':
            return httpx.Response(200, content=b'[' * 10000 + b'0' + b']' * 10000)
        return httpx.Response(200, content=b'bad')
    api_stub.routes['GET', '/health/ready'] = failure
    if authentication == 'unavailable':
        def unavailable(request):
            raise httpx.ConnectError('private details', request=request)
        api_stub.routes['GET', '/v1/auth/check'] = unavailable
    elif authentication == 'absent':
        monkeypatch.delenv('MUTACOMP_TOKEN')
    status = configured.status()
    assert status.server_ready is False
    assert status.server_connected is (health != 'network' or authentication == 'accepted')
    assert status.token_valid is (True if authentication == 'accepted' else None)
    assert status.error
    assert 'private details' not in status.error
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('failure', ['network', 'protocol', 'missing_endpoint', 'bad_token', 'keyring'])
def test_status_reports_unknown_auth_validity_separately(failure, configured, api_stub, monkeypatch):
    if failure == 'bad_token':
        monkeypatch.setenv('MUTACOMP_TOKEN', '')
    elif failure == 'keyring':
        monkeypatch.delenv('MUTACOMP_TOKEN')
        def locked(_service, _username):
            raise OSError('private vault details')
        monkeypatch.setattr(keyring, 'get_password', locked)
    else:
        def response(request):
            if failure == 'network':
                raise httpx.ConnectError('private network details', request=request)
            if failure == 'missing_endpoint':
                return httpx.Response(404)
            return httpx.Response(200, json={})
        api_stub.routes['GET', '/v1/auth/check'] = response
    status = configured.status()
    assert status.token_valid is (False if failure == 'bad_token' else None)
    if failure == 'keyring':
        assert status.token_available is None
        assert status.token_source == 'keyring'
    else:
        assert status.token_available is True
    assert status.error
    assert 'private' not in status.error
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('field', 'value'), [
    ('cwd', '\ud800'), ('image', '\ud800'), ('python', '\ud800'),
    ('env', {'KEY': '\ud800'}), ('env', {'\ud800': 'value'}),
])
def test_settings_reject_non_utf8_text(field, value):
    with pytest.raises(ValueError, match=field):
        Settings(**{field: value})


@pytest.mark.parametrize(('url', 'valid'), [
    ('http://host:bad/v1', False), ('https://[bad/v1', False),
    ('https://☃.invalid/v1', False), ('https://api.invalid/\0/v1', False),
    ('https://api.invalid/v1?', False), ('https://api.invalid/v1#', False),
    ('https://api.invalid/path%3F/v1', True), ('https://api.invalid/path%23/v1', True),
])
def test_url_syntax_is_validated(url, valid):
    """Prevent InvalidURL or misplaced API routes while preserving encoded path characters."""
    if valid:
        assert Settings(api_url=url).api_url == url
    else:
        with pytest.raises(ValueError, match='api_url'):
            Settings(api_url=url)


@pytest.mark.parametrize('field', ['cpu', 'ram', 'disk', 'request_timeout', 'retry_backoff'])
def test_huge_numeric_configuration_has_a_validation_error(field):
    """Large JSON integers fail validation without leaking a numeric overflow exception."""
    with pytest.raises(ValueError, match=field):
        Settings(**{field: 10 ** 400})


@pytest.mark.parametrize(('field', 'bad', 'value'), [
    ('cpu', 'not-a-number', 2), ('command_timeout', 'bad', 2),
    ('ask_for_token', 'not-a-bool', True), ('env', 'bad-json', {'LANG': 'C'}),
])
def test_explicit_settings_override_invalid_environment(field, bad, value, monkeypatch):
    """An unused lower-priority value cannot break an explicit valid setting."""
    monkeypatch.setenv('MUTACOMP_' + field.upper(), bad)
    assert getattr(Settings(**{field: value}), field) == value


@pytest.mark.parametrize(('field', 'bad', 'value'), [
    ('cpu', 'wrong', 2), ('command_timeout', -1, 2), ('env', {'bad=name': 'x'}, {}),
])
def test_explicit_settings_override_invalid_file_value(field, bad, value, tmp_path):
    (tmp_path / 'mutacomp.json').write_text(json.dumps({field: bad}))
    assert getattr(Settings(**{field: value}), field) == value
