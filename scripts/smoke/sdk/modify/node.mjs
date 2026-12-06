// Public Node SDK boundary used by run.py; stdout is the returned plan.
import { readFileSync } from 'node:fs';
import { Sandbox } from '../../../../sdk/node-ts/dist/index.js';
const request = JSON.parse(readFileSync(0, 'utf8'));
const target = request.connected
  ? await Sandbox.getRunning(request.name)
  : await Sandbox.get(request.name);
try {
  console.log(JSON.stringify(await target.modify(request.patch)));
} catch (error) {
  console.error(String(error));
  process.exitCode = 1;
}
