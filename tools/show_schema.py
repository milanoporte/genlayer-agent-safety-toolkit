import json
import pathlib
import sys
import urllib.request

code = pathlib.Path(sys.argv[1]).read_bytes()
payload = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "gen_getContractSchemaForCode",
    "params": ["0x" + code.hex()],
}
request = urllib.request.Request(
    "https://studio.genlayer.com/api",
    data=json.dumps(payload).encode(),
    headers={"content-type": "application/json", "user-agent": "dryrun/1.0"},
    method="POST",
)
data = json.loads(urllib.request.urlopen(request, timeout=180).read())
print(json.dumps(data, indent=1)[:6000])
