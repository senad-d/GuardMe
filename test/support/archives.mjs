import { crc32, gzipSync } from "node:zlib";

function field(buffer, offset, length, text) {
  buffer.write(text, offset, length, "utf8");
}

function blocks(data) {
  return [data, Buffer.alloc((512 - (data.length % 512)) % 512)];
}

function tarHeader(name, size, type = "0", link = "", prefix = "") {
  const header = Buffer.alloc(512);
  field(header, 0, 100, name);
  field(header, 100, 8, "0000644\0");
  field(header, 108, 8, "0000000\0");
  field(header, 116, 8, "0000000\0");
  field(header, 124, 12, `${size.toString(8).padStart(11, "0")}\0`);
  field(header, 136, 12, "00000000000\0");
  field(header, 148, 8, "        ");
  field(header, 156, 1, type);
  field(header, 157, 100, link);
  field(header, 257, 6, "ustar\0");
  field(header, 263, 2, "00");
  field(header, 345, 155, prefix);
  let sum = 0;
  for (const byte of header) sum += byte;
  field(header, 148, 8, `${sum.toString(8).padStart(6, "0")}\0 `);
  return header;
}

function paxRecord(key, value) {
  const body = ` ${key}=${value}\n`;
  let length = body.length + 1;
  while (String(length).length + Buffer.byteLength(body) !== length) length = String(length).length + Buffer.byteLength(body);
  return `${length}${body}`;
}

export function makeTar(entries) {
  const parts = [];
  for (const { name, content = "", type = "0", link = "", prefix = "", longName = false, pax } of entries) {
    const data = type === "0" ? Buffer.from(content) : Buffer.alloc(0);
    if (longName) {
      const long = Buffer.from(`${name}\0`);
      parts.push(tarHeader("././@LongLink", long.length, "L"), ...blocks(long));
    }
    if (pax) {
      const records = Buffer.from(Object.entries(pax).map(([key, value]) => paxRecord(key, value)).join(""));
      parts.push(tarHeader("PaxHeader", records.length, "x"), ...blocks(records));
    }
    parts.push(tarHeader(name.slice(0, 100), data.length, type, link, prefix), ...blocks(data));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}

export const makeTarGz = (entries) => gzipSync(makeTar(entries));

export function makeZip(entries) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const { name, content = "" } of entries) {
    const data = Buffer.from(content);
    const nameBytes = Buffer.from(name);
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    locals.push(local, nameBytes, data);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(0x0800, 8);
    entry.writeUInt32LE(crc, 16);
    entry.writeUInt32LE(data.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBytes.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}
