import json
import pytest
from stegosafety_taskkit.tasks import make_manifest, validate_manifest, run_approved_task, TaskError
def test_manifest_roundtrip():
    assert validate_manifest(make_manifest("display_message","Hello recipient"))["task"]=="display_message"
def test_create_note_is_confined_and_no_overwrite(tmp_path):
    m=validate_manifest(make_manifest("create_note","hello","note.txt"))
    assert run_approved_task(m,tmp_path)["created_file"]=="note.txt"
    assert (tmp_path/"note.txt").read_text()=="hello"
    with pytest.raises(TaskError): run_approved_task(m,tmp_path)
def test_rejects_shell_or_unknown_task():
    raw=json.dumps({"format":"ASCENT_TASK_V1","consent_required":True,"task":"shell","args":{"text":"whoami"}}).encode()
    with pytest.raises(TaskError): validate_manifest(raw)
def test_requires_consent():
    raw=json.dumps({"format":"ASCENT_TASK_V1","consent_required":False,"task":"display_message","args":{"text":"hello"}}).encode()
    with pytest.raises(TaskError): validate_manifest(raw)
@pytest.mark.parametrize("name",["../evil.txt","/tmp/evil.txt","..\\\\evil.txt"])
def test_rejects_path_traversal(name):
    raw=json.dumps({"format":"ASCENT_TASK_V1","consent_required":True,"task":"create_note","args":{"text":"x","filename":name}}).encode()
    with pytest.raises(TaskError): validate_manifest(raw)
def test_rejects_oversized_manifest():
    with pytest.raises(TaskError): validate_manifest(b"x"*(64*1024+1))
