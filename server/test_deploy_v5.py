"""audit 1305 L-4 / L-5 / L-6: ops/deploy_v5.sh with stub forge / cast (offline; nothing is deployed).
- the key reaches forge only as --private-key, never as DEPLOYER_KEY in its environment; EXPECT_DEPLOYER is passed;
- resume and broadcast need V5_DEPLOY_CONFIRM; a broadcast is refused while a saved sequence exists;
- a project .env with DEPLOYER_KEY is refused; chain 4663 is refused; the key is never printed."""
import os, subprocess, tempfile, shutil, json

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
ok = fail = 0
def check(name, cond, info=""):
    global ok, fail
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <-- " + str(info)[:300]), flush=True)
    if cond: ok += 1
    else: fail += 1

KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"      # anvil test account 0 (public test key)
tmp = tempfile.mkdtemp()
repo = os.path.join(tmp, "repo"); os.makedirs(os.path.join(repo, "ops")); shutil.copy(os.path.join(ROOT, "ops", "deploy_v5.sh"), os.path.join(repo, "ops", "deploy_v5.sh"))
log = os.path.join(tmp, "forge.json")
stub_forge = os.path.join(tmp, "forge"); open(stub_forge, "w").write("#!/usr/bin/env python3\nimport sys, os, json\njson.dump({'argv': sys.argv[1:], 'env': {k: os.environ.get(k) for k in ('DEPLOYER_KEY', 'EXPECT_DEPLOYER', 'ANNOUNCER', 'TOKEN', 'EXPECT_CHAIN_ID', 'V5_DEPLOY_CONFIRM')}}, open(%r, 'w'))\n" % log)
stub_cast = os.path.join(tmp, "cast"); open(stub_cast, "w").write("#!/bin/sh\necho 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\n")
os.chmod(stub_forge, 0o755); os.chmod(stub_cast, 0o755)

def envfile(cid="8453", key=KEY):
    p = os.path.join(tmp, "deployer.env")
    open(p, "w").write("DEPLOYER_KEY=%s\nBASE_RPC=https://mainnet.base.org\nANNOUNCER=0x55649E01B5Df198D18D95b5cc5051630cfD45564\nTOKEN=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913\nEXPECT_CHAIN_ID=%s\n" % (key, cid))
    return p

def run(mode, confirm=None, cid="8453", extra_env=None):
    if os.path.exists(log): os.remove(log)
    env = {k: v for k, v in os.environ.items() if k not in ("DEPLOYER_KEY", "V5_DEPLOY_CONFIRM")}
    env.update(FORGE=stub_forge, CAST=stub_cast, DEPLOYER_KEY="0xshouldnotpass")
    if confirm: env["V5_DEPLOY_CONFIRM"] = confirm
    if extra_env: env.update(extra_env)
    r = subprocess.run(["bash", os.path.join(repo, "ops", "deploy_v5.sh"), envfile(cid), mode], env=env, capture_output=True, text=True)
    called = json.load(open(log)) if os.path.exists(log) else None
    return r, called

r, c = run("simulate")
check("simulate: forge called with --private-key, no --broadcast / --resume", r.returncode == 0 and c and "--private-key" in c["argv"] and "--broadcast" not in c["argv"] and "--resume" not in c["argv"], r.stderr)
check("L-4 forge never sees DEPLOYER_KEY in its environment (an inherited one is unset too); EXPECT_DEPLOYER and the table values are passed", c and c["env"]["DEPLOYER_KEY"] is None and c["env"]["EXPECT_DEPLOYER"] == "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266" and c["env"]["TOKEN"] == "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", c)
check("the key is never printed", KEY not in r.stdout and KEY not in r.stderr and KEY[2:] not in r.stdout)
r, c = run("resume")
check("L-5 resume without the confirm phrase: refused, forge not called", r.returncode != 0 and c is None and "V5_DEPLOY_CONFIRM" in r.stderr, r.stderr)
r, c = run("resume", "deploy-v5-1")
check("L-5 resume with a wrong phrase: refused", r.returncode != 0 and c is None)
r, c = run("broadcast")
check("broadcast without the confirm phrase: refused, forge not called", r.returncode != 0 and c is None)
r, c = run("resume", "deploy-v5-8453")
check("resume with the phrase but no saved sequence: refused", r.returncode != 0 and c is None and "nothing to resume" in r.stderr, r.stderr)
r, c = run("broadcast", "deploy-v5-8453")
check("broadcast with the phrase: forge called with --broadcast and the phrase", r.returncode == 0 and c and "--broadcast" in c["argv"] and c["env"]["V5_DEPLOY_CONFIRM"] == "deploy-v5-8453", r.stderr)
saved = os.path.join(repo, "broadcast", "DeployStealthPayV5.s.sol", "8453"); os.makedirs(saved); open(os.path.join(saved, "run-latest.json"), "w").write("{}")
r, c = run("broadcast", "deploy-v5-8453")
check("a second broadcast while a saved sequence exists: refused", r.returncode != 0 and c is None and "exists" in r.stderr, r.stderr)
r, c = run("resume", "deploy-v5-8453")
check("L-5 resume with the phrase and a saved sequence: forge called with --resume", r.returncode == 0 and c and "--resume" in c["argv"], r.stderr)
r, c = run("simulate", cid="4663")
check("L-6 chain 4663 refused by the wrapper", r.returncode != 0 and c is None and "4663" not in (c or {}) and "Base" in r.stderr, r.stderr)
open(os.path.join(repo, ".env"), "w").write("DEPLOYER_KEY=0x01\n")
r, c = run("simulate")
check("L-4 a project .env with DEPLOYER_KEY: refused", r.returncode != 0 and c is None and ".env" in r.stderr, r.stderr)
os.remove(os.path.join(repo, ".env"))
gi = open(os.path.join(ROOT, ".gitignore")).read().split()
check("L-4 .gitignore ignores .env and *.env", ".env" in gi and "*.env" in gi)
shutil.rmtree(tmp, ignore_errors=True)
print("%d passed, %d failed" % (ok, fail), flush=True)
raise SystemExit(1 if fail else 0)
