import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { it } from 'node:test'

it('runs post cleanup even if setup stopped before saving downloads cache state', (t) => {
  const temp = mkdtempSync(join(tmpdir(), 'setup-micromamba-post-'))
  t.after(() => rmSync(temp, { recursive: true, force: true }))

  const workDir = join(temp, 'setup-micromamba')
  const runShell = join(workDir, 'micromamba-shell')
  mkdirSync(workDir)
  writeFileSync(runShell, '# test shell\n')

  const result = spawnSync(process.execPath, ['dist/post.js'], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      HOME: temp,
      USERPROFILE: temp,
      RUNNER_TEMP: temp,
      'INPUT_ENVIRONMENT-NAME': 'test-env',
      'INPUT_GENERATE-RUN-SHELL': 'true',
      'INPUT_INIT-SHELL': 'none',
      'INPUT_POST-CLEANUP': 'shell-init'
    },
    timeout: 15000
  })

  assert.ifError(result.error)
  assert.equal(result.status, 0, result.stdout + result.stderr)
  if (process.platform !== 'win32') {
    assert.equal(existsSync(runShell), false, 'the generated run script was not removed')
  }
})
