import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import * as wire from '../index.js';

const CACHE_DIR = path.resolve('.acvp-cache');
const BASE_URL = 'https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files';

const VECTORS = {
  keyGenPrompt: `${BASE_URL}/ML-KEM-keyGen-FIPS203/prompt.json`,
  keyGenExpected: `${BASE_URL}/ML-KEM-keyGen-FIPS203/expectedResults.json`,
  encapDecapPrompt: `${BASE_URL}/ML-KEM-encapDecap-FIPS203/prompt.json`,
  encapDecapExpected: `${BASE_URL}/ML-KEM-encapDecap-FIPS203/expectedResults.json`,
};

async function fetchCached(name, url) {
  await fs.mkdir(CACHE_DIR, { recursive: true });
  const file = path.join(CACHE_DIR, `${name}.json`);
  try {
    return JSON.parse(await fs.readFile(file, 'utf8'));
  } catch {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Failed to fetch ${url}: ${res.status}`);
    const data = await res.json();
    await fs.writeFile(file, JSON.stringify(data));
    return data;
  }
}

const fromHex = (hex) => (typeof hex === 'string' ? Buffer.from(hex, 'hex') : null);
const toHex = (buf) => Buffer.from(buf).toString('hex').toUpperCase();

function callDecap(ct, sk) {
  try {
    return wire.decapsulateMlKem512(ct, sk);
  } catch {
    return wire.decapsulateMlKem512(sk, ct);
  }
}

async function run() {
  const [kgPrompt, kgExpected, edPrompt, edExpected] = await Promise.all([
    fetchCached('mlkem-keyGen-prompt', VECTORS.keyGenPrompt),
    fetchCached('mlkem-keyGen-expected', VECTORS.keyGenExpected),
    fetchCached('mlkem-encapDecap-prompt', VECTORS.encapDecapPrompt),
    fetchCached('mlkem-encapDecap-expected', VECTORS.encapDecapExpected),
  ]);

  const counts = {
    keyGen: 0,
    encapsulation: 0,
    decapsulationBuffer: 0,
    decapsulationSecure: 0,
    encapsulationKeyCheck: 0,
    decapsulationKeyCheck: 0,
  };

  // 1. ML-KEM-keyGen-FIPS203
  const kgExpByGroup = new Map(kgExpected.testGroups.map((g) => [g.tgId, g]));
  for (const group of kgPrompt.testGroups) {
    if (group.parameterSet !== 'ML-KEM-512') continue;
    const expGroup = kgExpByGroup.get(group.tgId);
    if (!expGroup) continue;
    const expByTc = new Map(expGroup.tests.map((t) => [t.tcId, t]));

    for (const tc of group.tests) {
      const exp = expByTc.get(tc.tcId);
      assert.ok(exp, `Missing keyGen expected result (tgId=${group.tgId}, tcId=${tc.tcId})`);

      const { ek, dk } = wire.acvpKeyGenMlKem512(fromHex(tc.d), fromHex(tc.z));
      assert.equal(toHex(ek), exp.ek.toUpperCase(), `ML-KEM-512 keyGen ek mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
      assert.equal(toHex(dk), exp.dk.toUpperCase(), `ML-KEM-512 keyGen dk mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
      counts.keyGen++;
    }
  }

  // 2. ML-KEM-encapDecap-FIPS203
  const edExpByGroup = new Map(edExpected.testGroups.map((g) => [g.tgId, g]));
  for (const group of edPrompt.testGroups) {
    if (group.parameterSet !== 'ML-KEM-512') continue;
    const expGroup = edExpByGroup.get(group.tgId);
    if (!expGroup) continue;
    const expByTc = new Map(expGroup.tests.map((t) => [t.tcId, t]));

    for (const tc of group.tests) {
      const exp = expByTc.get(tc.tcId);
      assert.ok(exp, `Missing ${group.function} expected result (tgId=${group.tgId}, tcId=${tc.tcId})`);

      switch (group.function) {
        case 'encapsulation': {
          const { c, k } = wire.acvpEncapsulateMlKem512(fromHex(tc.ek), fromHex(tc.m));
          assert.equal(toHex(c), exp.c.toUpperCase(), `ML-KEM-512 encaps c mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
          assert.equal(toHex(k), exp.k.toUpperCase(), `ML-KEM-512 encaps k mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
          counts.encapsulation++;
          break;
        }

        case 'decapsulation': {
          const dk = fromHex(tc.dk || group.dk);
          const ct = fromHex(tc.c || tc.ct);
          const expectedHex = (exp.k || exp.ss || '').toUpperCase();

          const ssBuf = callDecap(ct, dk);
          assert.equal(toHex(ssBuf), expectedHex, `ML-KEM-512 Buffer Decap mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
          counts.decapsulationBuffer++;

          const secureDk = wire.allocateSecret(dk);
          try {
            const ssSec = callDecap(ct, secureDk);
            assert.equal(toHex(ssSec), expectedHex, `ML-KEM-512 SecureSecretHandle Decap mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
            counts.decapsulationSecure++;
          } finally {
            wire.destroySecret(secureDk);
          }
          break;
        }

        case 'encapsulationKeyCheck': {
          const passed = wire.validateMlKem512EncapsulationKey(fromHex(tc.ek));
          assert.equal(passed, exp.testPassed, `ML-KEM-512 ekCheck mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
          counts.encapsulationKeyCheck++;
          break;
        }

        case 'decapsulationKeyCheck': {
          const passed = wire.validateMlKem512DecapsulationKey(fromHex(tc.dk));
          assert.equal(passed, exp.testPassed, `ML-KEM-512 dkCheck mismatch (tgId=${group.tgId}, tcId=${tc.tcId})`);
          counts.decapsulationKeyCheck++;
          break;
        }

        default:
          throw new Error(`Unhandled ACVP function: ${group.function}`);
      }
    }
  }

  assert.ok(counts.keyGen > 0, 'No ML-KEM-512 ACVP keyGen vectors executed');
  assert.ok(counts.encapsulation > 0, 'No ML-KEM-512 ACVP encapsulation vectors executed');
  assert.ok(counts.decapsulationBuffer > 0, 'No ML-KEM-512 ACVP decapsulation vectors executed');
  assert.ok(counts.encapsulationKeyCheck > 0, 'No ML-KEM-512 ACVP encapsulationKeyCheck vectors executed');
  assert.ok(counts.decapsulationKeyCheck > 0, 'No ML-KEM-512 ACVP decapsulationKeyCheck vectors executed');

  console.log(
    `PASS: NIST ACVP FIPS 203 ML-KEM-512 verified bit-exact — ` +
    `keyGen=${counts.keyGen}, encaps=${counts.encapsulation}, ` +
    `decaps(Buffer)=${counts.decapsulationBuffer}, decaps(SecureHandle)=${counts.decapsulationSecure}, ` +
    `ekCheck=${counts.encapsulationKeyCheck}, dkCheck=${counts.decapsulationKeyCheck}.`
  );
}

run().catch((err) => {
  console.error('ACVP FIPS 203 KAT FAILURE:', err);
  process.exit(1);
});
