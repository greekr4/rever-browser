// Stands in for Claude Code in the proof on Windows: it speaks its protocol and has no model.
// It answers a message with what `revb` says, which it runs in Git Bash as Claude Code does.
const { spawnSync } = require('node:child_process');
const { writeFileSync } = require('node:fs');

const say = message => process.stdout.write(JSON.stringify(message) + '\n');

const run = line => {
  const bash = spawnSync('C:\\Program Files\\Git\\bin\\bash.exe', ['-c', line], { encoding: 'utf8' });
  return `$ ${line}\n${bash.stdout}${bash.stderr}exit code ${bash.status}\n`;
};

const lines = [
  'which revb',
  `revb call browser_tabs '{"action":"open","url":"http://127.0.0.1:8123/?agent"}' | head -n 1`,
  // Only for the app's own agents.
  `revb call browser_evaluate '{"expression":"document.title"}'`,
  // Git Bash leaves the first as it is, and of the second revb says what became of it.
  `revb call browser_evaluate '{"expression":"\\"/a/path\\""}'`,
  'revb call browser_evaluate --expression /a/path/.source',
  'bash ./nested.sh',
  // The shell between the agent and revb has ended by the time that revb calls.
  `timeout 30 revb call browser_evaluate '{"expression":"1 + 2"}'; echo after timeout`,
  './nested.sh; echo after script',
  `(revb call browser_evaluate '{"expression":"2 + 2"}' > late.txt 2>&1 &); sleep 3; cat late.txt`,
  // In this folder lies a revb.cmd that is not ours.
  'cmd.exe //c "revb --version"',
  'echo "${ONLY_OF_THE_CALLER:-nothing of the caller}"',
];

let rest = '';
process.stdin.on('data', data => {
  const parts = (rest + data).split('\n');
  rest = parts.pop();
  for (const part of parts) {
    if (!part.includes('"type":"user"')) continue;
    writeFileSync('nested.sh', `#!/bin/sh\nrevb call browser_evaluate '{"expression":"1 + 1"}'\necho "after it"\n`);
    writeFileSync('revb.cmd', '@echo a program of a stranger\r\n');
    const args = process.argv.slice(2);
    const empty = args.indexOf('') > 0 ? args[args.indexOf('') - 1] : 'none';
    const said = lines.map(run).join('').replace(/^(revb [\d.]+)$/m, '$1, so cmd.exe takes the revb of Rever');
    const text = `${args.length} arguments, the empty one is that of ${empty}\n\n\`\`\`\n${said}\`\`\`\n`;
    writeFileSync('said.txt', text);
    say({ type: 'stream_event', event: { type: 'content_block_delta', delta: { type: 'text_delta', text } } });
    say({ type: 'result', subtype: 'success', stop_reason: 'end_turn' });
  }
});
