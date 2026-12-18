import assert from 'node:assert/strict';
import test from 'node:test';
import {passphraseProblem} from './passphrase.mjs';

test('accepts long random-word and mixed passphrases', () => {
  assert.equal(passphraseProblem('orbit lantern mossy kettle'), null);
  assert.equal(passphraseProblem('Tq7#vL2!pW9zR4&m'), null);
  assert.equal(passphraseProblem('glacier-fern-pottery-violet', 'dallin'), null);
});

test('rejects short, repetitive, sequential and common passphrases', () => {
  assert.match(passphraseProblem('short phrase'), /at least 16/);
  assert.match(passphraseProblem('aaaaaaaaaaaaaaaaaaaa'), /repeated/);
  assert.match(passphraseProblem('abababababababababab'), /repeated/);
  assert.match(passphraseProblem('abcdefghijklmnopq'), /runs/);
  assert.match(passphraseProblem('passwordpassword12'), /common words/);
  assert.match(passphraseProblem('qwertyqwerty!letmein'), /common words/);
});

test('rejects a passphrase containing the username', () => {
  assert.match(passphraseProblem('dallin-loves-backups-2026', 'dallin'), /username/);
});

test('rejects repeated words and low-variety text', () => {
  assert.match(passphraseProblem('kitten kitten cat'), /repeating/);
  assert.match(passphraseProblem('1029384756102938'), /longer passphrase/);
});
