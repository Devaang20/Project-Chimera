# Test setup: temporary database, logins, sample binary

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

TMP = Path(tempfile.mkdtemp(prefix="chimera-test-"))
os.environ["DATA_DIR"] = str(TMP)
os.environ["DATABASE_URL"] = f"sqlite:///{TMP / 'test.db'}"
os.environ["FAKE_DYNAMIC_SECONDS"] = "0"
os.environ["DYNAMIC_MODE"] = "fake"

from fastapi.testclient import TestClient

from app.main import app

SAMPLE_C = r"""
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
int main(){
    FILE *f=fopen("/tmp/test.dat","w");
    if(f){fputs("x",f);fclose(f);}
    if(fork()==0){execlp("ls","ls",NULL);}
    int s=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in a={0};
    a.sin_family=AF_INET;
    a.sin_port=htons(9000);
    inet_pton(AF_INET,"127.0.0.1",&a.sin_addr);
    connect(s,(struct sockaddr*)&a,sizeof(a));
    return 0;
}
"""


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def token(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin(client):
    return token(client, "admin", "admin")


@pytest.fixture(scope="session")
def analyst(client):
    return token(client, "analyst", "analyst")


@pytest.fixture(scope="session")
def network_sample():
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    src = TMP / "sample.c"
    out = TMP / "sample"
    src.write_text(SAMPLE_C)
    subprocess.run(["gcc", str(src), "-o", str(out)], check=True)
    return out.read_bytes()
