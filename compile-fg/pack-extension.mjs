// Packages a built Chromium companion folder without third-party tools.
//   node pack-extension.mjs crx   <folder> <private-key.pem> <out.crx>   signed CRX3 (ID checked against manifest "key")
//   node pack-extension.mjs store <folder> <out.zip>                     Chrome Web Store upload (manifest "key" removed)
//   node pack-extension.mjs keygen <out.pem>                             new RSA-2048 key; prints its ID and public key
//   node pack-extension.mjs id <private-key.pem>                         prints the extension ID of an existing key
// The zip is deterministic: sorted names, fixed timestamps, no directory entries.
import {createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign} from "node:crypto";
import {existsSync, readdirSync, readFileSync, statSync, writeFileSync} from "node:fs";
import path from "node:path";
import {crc32, deflateRawSync} from "node:zlib";

const fail = message => { console.error(`pack-extension: ${message}`); process.exit(1); };
const idFromDer = der => [...createHash("sha256").update(der).digest().subarray(0, 16).toString("hex")]
  .map(nibble => String.fromCharCode(97 + parseInt(nibble, 16))).join("");
const publicDer = pem => createPublicKey(createPrivateKey(pem)).export({type: "spki", format: "der"});

function files(root) {
  const found = [];
  const walk = folder => {
    for (const name of readdirSync(folder)) {
      const full = path.join(folder, name), info = statSync(full);
      if (info.isDirectory()) walk(full); else found.push(path.relative(root, full).split(path.sep).join("/"));
    }
  };
  walk(root);
  return found.sort();
}
function zip(entries) {
  // 2026-01-01 00:00 in MS-DOS format.
  const time = 0, date = ((2026 - 1980) << 9) | (1 << 5) | 1;
  const locals = [], centrals = [];
  let offset = 0;
  for (const [name, data] of entries) {
    const nameBytes = Buffer.from(name, "utf8"), packed = deflateRawSync(data, {level: 9}), crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6); local.writeUInt16LE(8, 8);
    local.writeUInt16LE(time, 10); local.writeUInt16LE(date, 12); local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(packed.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(nameBytes.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10); central.writeUInt16LE(time, 12); central.writeUInt16LE(date, 14); central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(packed.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(0o100644 << 16 >>> 0, 38); central.writeUInt32LE(offset, 42);
    locals.push(local, nameBytes, packed); centrals.push(central, nameBytes);
    offset += local.length + nameBytes.length + packed.length;
  }
  const directory = Buffer.concat(centrals), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}
function varint(value) {
  const bytes = [];
  do { let byte = value & 0x7f; value = Math.floor(value / 128); if (value) byte |= 0x80; bytes.push(byte); } while (value);
  return Buffer.from(bytes);
}
const field = (number, data) => Buffer.concat([varint(number * 8 + 2), varint(data.length), data]);

function packageEntries(folder, stripKey) {
  if (!existsSync(path.join(folder, "manifest.json"))) fail(`${folder} has no manifest.json`);
  return files(folder).map(name => {
    let data = readFileSync(path.join(folder, name));
    if (name === "manifest.json" && stripKey) {
      const manifest = JSON.parse(data.toString("utf8"));
      delete manifest.key; // The Chrome Web Store rejects uploads that carry a key.
      data = Buffer.from(JSON.stringify(manifest, null, 2) + "\n", "utf8");
    }
    return [name, data];
  });
}

const [mode, ...args] = process.argv.slice(2);
if (mode === "keygen") {
  if (!args[0] || existsSync(args[0])) fail("keygen needs a new output path (existing keys are never overwritten)");
  const {privateKey} = generateKeyPairSync("rsa", {modulusLength: 2048});
  const pem = privateKey.export({type: "pkcs8", format: "pem"});
  writeFileSync(args[0], pem, {mode: 0o600});
  const der = publicDer(pem);
  console.log(`id=${idFromDer(der)}\nkey=${der.toString("base64")}`);
} else if (mode === "id") {
  console.log(idFromDer(publicDer(readFileSync(args[0]))));
} else if (mode === "store") {
  const [folder, out] = args;
  writeFileSync(out, zip(packageEntries(folder, true)));
  console.log(out);
} else if (mode === "crx") {
  const [folder, keyPath, out] = args;
  if (!existsSync(keyPath)) fail(`private key not found: ${keyPath}`);
  const pem = readFileSync(keyPath), der = publicDer(pem), id = idFromDer(der);
  const manifest = JSON.parse(readFileSync(path.join(folder, "manifest.json"), "utf8"));
  if (manifest.key) {
    const expected = idFromDer(Buffer.from(manifest.key, "base64"));
    if (expected !== id) fail(`${keyPath} signs extension ${id}, but the manifest key is ${expected}. Use the matching key.`);
  }
  const archive = zip(packageEntries(folder, false));
  const signedData = field(1, Buffer.from(id.split("").map(c => c.charCodeAt(0) - 97).reduce((bytes, nibble, index) => {
    if (index % 2 === 0) bytes.push(nibble << 4); else bytes[bytes.length - 1] |= nibble; return bytes; }, [])));
  const length = Buffer.alloc(4); length.writeUInt32LE(signedData.length, 0);
  const signature = sign("sha256", Buffer.concat([Buffer.from("CRX3 SignedData\0", "latin1"), length, signedData, archive]), createPrivateKey(pem));
  const header = Buffer.concat([field(2, Buffer.concat([field(1, der), field(2, signature)])), field(10000, signedData)]);
  const prefix = Buffer.alloc(12);
  prefix.write("Cr24", 0, "latin1"); prefix.writeUInt32LE(3, 4); prefix.writeUInt32LE(header.length, 8);
  writeFileSync(out, Buffer.concat([prefix, header, archive]));
  console.log(`${out} (extension ID ${id})`);
} else if (mode === "verify") {
  // Independent parse of a CRX3 file: header, proof, crx_id and signature.
  const data = readFileSync(args[0]);
  if (data.toString("latin1", 0, 4) !== "Cr24" || data.readUInt32LE(4) !== 3) fail("not a CRX3 file");
  const headerLength = data.readUInt32LE(8), header = data.subarray(12, 12 + headerLength), archive = data.subarray(12 + headerLength);
  const read = buffer => { const fields = []; let at = 0;
    const next = () => { let value = 0, scale = 1, byte; do { byte = buffer[at++]; value += (byte & 0x7f) * scale; scale *= 128; } while (byte & 0x80); return value; };
    while (at < buffer.length) { const key = next(); if ((key & 7) !== 2) fail("unexpected protobuf wire type"); const size = next();
      fields.push([Math.floor(key / 8), buffer.subarray(at, at + size)]); at += size; }
    return fields; };
  const top = read(header), proof = read(top.find(([number]) => number === 2)?.[1] || fail("no RSA proof"));
  const der = proof.find(([n]) => n === 1)[1], signature = proof.find(([n]) => n === 2)[1];
  const signedData = top.find(([number]) => number === 10000)?.[1] || fail("no signed header data");
  const crxId = read(signedData).find(([n]) => n === 1)[1];
  if (!crxId.equals(createHash("sha256").update(der).digest().subarray(0, 16))) fail("crx_id does not match the public key");
  const length = Buffer.alloc(4); length.writeUInt32LE(signedData.length, 0);
  const {verify} = await import("node:crypto");
  if (!verify("sha256", Buffer.concat([Buffer.from("CRX3 SignedData\0", "latin1"), length, signedData, archive]), createPublicKey({key: der, format: "der", type: "spki"}), signature))
    fail("signature check failed");
  if (archive.readUInt32LE(0) !== 0x04034b50) fail("payload is not a zip archive");
  console.log(`verified ${args[0]}: extension ID ${idFromDer(der)}`);
} else fail("usage: crx <folder> <key.pem> <out.crx> | store <folder> <out.zip> | verify <file.crx> | keygen <out.pem> | id <key.pem>");
