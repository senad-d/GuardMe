import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { archiveCall, extractedPaths, listArchive } from "../src/policy/archive-contents.ts";
import { makeTar, makeTarGz, makeZip } from "./support/archives.mjs";
import { outsideRoot } from "./support/outside-root.mjs";

const call = (text) => {
  const [name, ...args] = text.split(" ");
  return archiveCall(name, args);
};

const shape = (text, keys) => {
  const found = call(text);
  return found && Object.fromEntries(keys.map((key) => [key, found[key]]));
};

test("archive contents A1: a tar call names its mode, its archive, its folder and its members", () => {
  const keys = ["kind", "archive", "folder", "picks"];
  assert.deepEqual(shape("tar -xf a.tar", keys), { kind: "extract", archive: "a.tar", folder: undefined, picks: [] });
  assert.deepEqual(shape("tar xzf a.tgz", keys), { kind: "extract", archive: "a.tgz", folder: undefined, picks: [] });
  assert.deepEqual(shape("tar -xzvf a.tgz -C out", keys), { kind: "extract", archive: "a.tgz", folder: "out", picks: [] });
  assert.deepEqual(shape("tar xfC a.tar out", keys), { kind: "extract", archive: "a.tar", folder: "out", picks: [] });
  assert.deepEqual(shape("tar --extract --file=a.tar --directory out", keys), { kind: "extract", archive: "a.tar", folder: "out", picks: [] });
  assert.deepEqual(shape("tar -x -f a.tar --directory=out lib/x.js docs", keys), { kind: "extract", archive: "a.tar", folder: "out", picks: ["lib/x.js", "docs"] });
  assert.deepEqual(shape("bsdtar -xf a.zip", keys), { kind: "extract", archive: "a.zip", folder: undefined, picks: [] });
  assert.deepEqual(shape("tar -tf a.tar", ["kind", "archive"]), { kind: "list", archive: "a.tar" });
  assert.deepEqual(shape("tar -xz", keys), { kind: "extract", archive: undefined, folder: undefined, picks: [] });
  assert.deepEqual(shape("tar -xf -", keys), { kind: "extract", archive: undefined, folder: undefined, picks: [] });
  assert.equal(call("tar --version"), undefined);
});

test("archive contents A2: the options that change where a member lands are read", () => {
  assert.equal(call("tar -xf a.tar --strip-components=2").strip, 2);
  assert.equal(call("tar -xf a.tar --strip-components 1").strip, 1);
  assert.equal(call("tar -xPf a.tar").keepsNames, true);
  assert.equal(call("tar -xf a.tar --absolute-names").keepsNames, true);
  assert.equal(call("tar -xOf a.tar m").toStdout, true);
  assert.equal(call("tar -xf a.tar --to-stdout").toStdout, true);
  assert.equal(call("tar -xf a.tar --one-top-level=top").folder, "top");
  assert.equal(call("tar -xf a.tar -C out --one-top-level=top").folder, "out/top");
  assert.equal(call("tar -xf pkg-1.2.tar.gz --one-top-level").folder, "pkg-1.2");
  for (const text of ["tar -xf a.tar --transform=s/a/b/", "tar -xf a.tar --xform s/a/b/", "tar -xf a.tar -s /a/b/", "tar -xif a.tar", "tar -xf a.tar -f b.tar", "tar -xf host:a.tar"]) {
    assert.equal(typeof call(text).unknown, "string", text);
  }
  assert.deepEqual(shape("tar -xf a.tar lib/x.js", ["unknown", "patternPicks"]), { unknown: undefined, patternPicks: false });
  assert.equal(call("tar -xf a.tar lib/*.js").patternPicks, true);
  assert.equal(call("tar -xf a.tar --wildcards lib").patternPicks, true);
});

test("archive contents A3: a tar call that makes an archive names its inputs from the folder it changes to", () => {
  const keys = ["kind", "archive", "inputs"];
  assert.deepEqual(shape("tar -cf out.tar src lib", keys), { kind: "create", archive: "out.tar", inputs: ["src", "lib"] });
  assert.deepEqual(shape("tar czf out.tgz -C stage .", keys), { kind: "create", archive: "out.tgz", inputs: ["stage/."] });
  assert.deepEqual(shape("tar -cf out.tar -C a x -C b y", keys), { kind: "create", archive: "out.tar", inputs: ["a/x", "a/b/y"] });
  assert.deepEqual(shape("tar -cf out.tar -C /abs x", keys), { kind: "create", archive: "out.tar", inputs: ["/abs/x"] });
  assert.deepEqual(shape("tar -rf out.tar more", keys), { kind: "create", archive: "out.tar", inputs: ["more"] });
  assert.deepEqual(shape("tar -cf - src", keys), { kind: "create", archive: undefined, inputs: ["src"] });
  assert.deepEqual(call("tar -cf out.tar --exclude=node_modules --exclude .git src").excludes, ["node_modules", ".git"]);
  assert.deepEqual(call("tar -cf out.tar --exclude=a src --exclude=b --exclude=c/").excludes, ["a"]);
  assert.deepEqual(call("tar -cf out.tar --anchored --exclude=a src").excludes, []);
  assert.equal(call("tar -chf out.tar src").followsLinks, true);
  assert.equal(call("tar -cf out.tar --dereference src").followsLinks, true);
  assert.equal(call("tar -cf out.tar src").followsLinks, false);
  assert.equal(typeof call("tar -cf out.tar -T names.txt").unknown, "string");
});

test("archive contents A4: unzip, zip and the module forms of python are read", () => {
  const keys = ["kind", "archive", "folder", "picks"];
  assert.deepEqual(shape("unzip a.zip", keys), { kind: "extract", archive: "a.zip", folder: undefined, picks: [] });
  assert.deepEqual(shape("unzip -o -q a.zip -d out", keys), { kind: "extract", archive: "a.zip", folder: "out", picks: [] });
  assert.deepEqual(shape("unzip a.zip lib/x.js -x lib/y.js -d out", keys), { kind: "extract", archive: "a.zip", folder: "out", picks: ["lib/x.js"] });
  assert.equal(call("unzip -j a.zip").flat, true);
  assert.equal(call("unzip -p a.zip lib/x.js").toStdout, true);
  assert.equal(call("unzip -l a.zip").kind, "list");
  assert.equal(call("unzip -Z1 a.zip").kind, "list");
  assert.equal(call("unzip -: a.zip").keepsNames, true);
  assert.deepEqual(shape("unzip *.zip", ["archive", "unknown"]), { archive: "*.zip", unknown: undefined });
  assert.deepEqual(shape("unzip $FILE -d out", ["archive", "folder"]), { archive: undefined, folder: "out" });
  assert.equal(call("tar -xf $FILE").archive, undefined);
  assert.equal(call("jar tf $FILE").archive, undefined);
  assert.deepEqual(shape("python3 -m zipfile -e a.zip out", keys), { kind: "extract", archive: "a.zip", folder: "out", picks: [] });
  assert.deepEqual(shape("python3 -m tarfile -e a.tar", keys), { kind: "extract", archive: "a.tar", folder: undefined, picks: [] });
  assert.equal(call("python3 -m zipfile -l a.zip").kind, "list");
  assert.equal(call("python3 script.py"), undefined);
  assert.deepEqual(shape("zip -r out.zip src lib", ["kind", "archive", "inputs", "followsLinks"]), { kind: "create", archive: "out.zip", inputs: ["src", "lib"], followsLinks: true });
  assert.equal(call("zip -ry out.zip src").followsLinks, false);
  assert.deepEqual(call("zip out.zip a.txt").inputs, ["a.txt"]);
  assert.deepEqual(shape("jar xf a.jar", ["kind", "archive", "unknown"]), { kind: "extract", archive: "a.jar", unknown: undefined });
  for (const text of ["7z x a.7z", "7z e a.7z -oout", "cpio -i", "pax -r", "ditto -x -k a.zip out", "unrar x a.rar", "unar a.rar"]) {
    const found = call(text);
    assert.equal(found?.kind, "extract", text);
    assert.equal(typeof found.unknown, "string", text);
  }
  assert.equal(call("7z e a.7z -oout").folder, "out");
  assert.equal(call("ditto -x -k a.zip out").folder, "out");
  assert.equal(call("7z l a.7z")?.kind, "list");
  assert.equal(call("jar tf a.jar")?.kind, "list");
});

test("archive contents A5: the members of a tar, a compressed tar and a zip file are listed", async () => {
  const root = outsideRoot("guardme-archive-list-");
  const write = async (name, data) => {
    await writeFile(join(root, name), data);
    return join(root, name);
  };
  const long = `${"d/".repeat(60)}file.txt`;
  const tar = await write("a.tar", makeTar([
    { name: "lib/", type: "5" }, { name: "lib/x.js", content: "1" }, { name: "l", type: "2", link: "lib" }, { name: "h", type: "1", link: "lib/x.js" },
    { name: long, content: "A", longName: true }, { name: "short.txt", content: "A", pax: { path: "pax/äö/name.txt" } }, { name: "name.txt", content: "A", prefix: "pre/fix" },
  ]));
  assert.deepEqual((await listArchive(tar)).members, [
    { name: "lib/", kind: "folder" }, { name: "lib/x.js", kind: "file" }, { name: "l", kind: "link", target: "lib" }, { name: "h", kind: "hardlink", target: "lib/x.js" },
    { name: long, kind: "file" }, { name: "pax/äö/name.txt", kind: "file" }, { name: "pre/fix/name.txt", kind: "file" },
  ]);
  const big = "x".repeat(5000);
  const gz = await write("a.tgz", makeTarGz([{ name: "one.txt", content: big }, { name: ".pi/guardme.yaml", content: "version: 1\n" }]));
  assert.deepEqual((await listArchive(gz)).members.map(({ name }) => name), ["one.txt", ".pi/guardme.yaml"]);
  const zip = await write("a.zip", makeZip([{ name: "lib/x.js", content: "1" }, { name: "lib/sub/", content: "" }, { name: ".env", content: "A=1" }]));
  assert.deepEqual((await listArchive(zip)).members, [{ name: "lib/x.js", kind: "file" }, { name: "lib/sub/", kind: "folder" }, { name: ".env", kind: "file" }]);
  assert.deepEqual((await listArchive(await write("empty.tar", Buffer.alloc(1024)))).members, []);
  assert.deepEqual((await listArchive(await write("empty.zip", makeZip([])))).members, []);
});

test("archive contents A6: a file that cannot be read to its end is unknown", async () => {
  const root = outsideRoot("guardme-archive-unknown-");
  const write = async (name, data) => {
    await writeFile(join(root, name), data);
    return join(root, name);
  };
  const unknown = async (path, limit) => typeof (await listArchive(path, limit)).unknown;
  const tar = makeTar([{ name: "a.txt", content: "1" }, { name: "b.txt", content: "2" }, { name: "c.txt", content: "3" }]);
  assert.equal(await unknown(await write("xz.tar.xz", Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 1, 2, 3]))), "string");
  assert.equal(await unknown(await write("bz.tar.bz2", Buffer.from("BZh91AY&SY"))), "string");
  assert.equal(await unknown(await write("text.tar", Buffer.from("not an archive\n".repeat(60)))), "string");
  assert.equal(await unknown(await write("cut.tar", tar.subarray(0, 700))), "string");
  assert.equal(await unknown(await write("cut.tgz", makeTarGz([{ name: "a.txt", content: "x".repeat(9000) }]).subarray(0, 40))), "string");
  assert.equal(await unknown(await write("cut.zip", makeZip([{ name: "a.txt", content: "1" }]).subarray(0, 20))), "string");
  assert.equal(await unknown(join(root, "missing.tar")), "string");
  assert.equal(await unknown(root), "string");
  assert.equal(await unknown(await write("many.tar", tar), 2), "string");
  assert.equal(await unknown(await write("many.zip", makeZip([{ name: "a" }, { name: "b" }, { name: "c" }])), 2), "string");
  assert.equal((await listArchive(join(root, "many.tar"), 3)).members.length, 3);
  const broken = Buffer.from(tar);
  broken[1] = 0x5a;
  assert.equal(await unknown(await write("sum.tar", broken)), "string");
});

test("archive contents A7: a member lands where the options of the call put it", () => {
  const paths = (text, members) => extractedPaths(call(text), members.map((member) => typeof member === "string" ? { name: member, kind: member.endsWith("/") ? "folder" : "file" } : member));
  assert.deepEqual(paths("tar -xf a.tar", ["lib/", "lib/x.js", "./.pi/guardme.yaml", "a//b/./c.txt"]), { writes: ["lib/x.js", ".pi/guardme.yaml", "a/b/c.txt"], reads: [], links: [] });
  assert.deepEqual(paths("tar -xf a.tar --strip-components=1", ["pkg/", "pkg/.env", "top.txt", "pkg/lib/x.js"]).writes, [".env", "lib/x.js"]);
  assert.deepEqual(paths("tar -xf a.tar lib docs/a.md", ["lib/x.js", "lib2/y.js", "docs/a.md", "docs/b.md", ".env"]).writes, ["lib/x.js", "docs/a.md"]);
  assert.deepEqual(paths("tar -xOf a.tar", ["lib/x.js", ".env"]), { writes: [], reads: ["lib/x.js", ".env"], links: [] });
  assert.deepEqual(paths("unzip -j a.zip", ["lib/x.js", "deep/down/.env"]).writes, ["x.js", ".env"]);
  assert.deepEqual(paths("unzip -p a.zip lib/x.js", ["lib/x.js", ".env"]), { writes: [], reads: ["lib/x.js"], links: [] });
});

test("archive contents A8: a name that points out of the folder is followed the way each tool reads it", () => {
  const paths = (text, members) => extractedPaths(call(text), members.map((member) => typeof member === "string" ? { name: member, kind: "file" } : member));
  assert.deepEqual(paths("tar -xf a.tar", ["/etc/x", "../up.txt", "a/../../.pi/guardme.yaml"]).writes, ["etc/x", "up.txt", ".pi/guardme.yaml", "a/.pi/guardme.yaml"]);
  assert.deepEqual(paths("tar -xPf a.tar", ["/etc/x", "../up.txt"]).writes, ["/etc/x", "../up.txt", "up.txt"]);
  assert.deepEqual(paths("unzip -: a.zip", ["../up.txt"]).writes, ["../up.txt", "up.txt"]);
  assert.deepEqual(paths("tar -xf a.tar", [{ name: "sub", kind: "link", target: ".pi" }, "sub/guardme.yaml"]).writes, ["sub", "sub/guardme.yaml", ".pi/guardme.yaml"]);
  assert.deepEqual(paths("tar -xf a.tar", [{ name: "a/sub", kind: "link", target: "../docs" }, "a/sub/deep/x.md"]).writes, ["a/sub", "a/sub/deep/x.md", "docs/deep/x.md"]);
  assert.deepEqual(paths("tar -xf a.tar", [{ name: "out", kind: "link", target: "/etc" }, "out/x"]).writes, ["out", "out/x", "/etc/x"]);
  assert.deepEqual(paths("tar -xf a.tar", [{ name: "copy", kind: "hardlink", target: ".env" }]), { writes: ["copy", ".env"], reads: [".env"], links: [] });
});
