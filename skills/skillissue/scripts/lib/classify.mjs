// File classification: what kind of file is this, judged by name and by the
// first bytes. The two are compared, because a file that claims to be a
// picture and starts like a program is the oldest trick there is.

const set = (s) => new Set(s.split(/\s+/).filter(Boolean));

export const SCRIPT_EXT = set(`sh bash zsh fish ksh csh command tool ps1 psm1 psd1 bat cmd py pyw js mjs cjs jsx
  ts mts cts tsx rb pl pm php lua go rs swift kt kts java cs c cc cpp h hpp m mm scala groovy gradle r jl dart ex exs
  erl clj vbs vbe wsf wsh jse hta applescript awk sed tcl nim zig sql mk cmake nix tf ahk au3`);

export const DOC_EXT = set('md mdx mdc markdown txt rst adoc org prompt');

export const CONFIG_EXT = set(`json jsonc json5 jsonl ndjson yaml yml toml ini cfg conf env properties plist xml lock
  editorconfig npmrc`);

export const WEB_EXT = set(`html htm svg css scss less vue svelte astro xsd xsl xslt dtd csv tsv tex bib ipynb map
  graphql proto diff patch log tmpl tpl j2 jinja hbs mustache ejs liquid`);

export const ASSET_EXT = set(`png jpg jpeg gif webp bmp ico icns tiff tif avif heic psd ai eps ttf otf woff woff2
  eot mp3 wav ogg flac m4a aac mp4 mov webm mkv avi pdf docx xlsx pptx odt ods odp doc xls ppt epub`);

// Extension to a short kind. "pe" is a Windows program or library.
export const EXEC_EXT = new Map(
  Object.entries({
    exe: 'pe', dll: 'pe', scr: 'pe', com: 'pe', sys: 'pe', cpl: 'pe', ocx: 'pe', drv: 'pe', pyd: 'pe',
    msi: 'installer', msix: 'installer', appx: 'installer', msp: 'installer', dmg: 'installer', pkg: 'installer',
    deb: 'installer', rpm: 'installer', apk: 'installer', ipa: 'installer',
    so: 'native', dylib: 'native', node: 'native', elf: 'native', appimage: 'native', run: 'native',
    jar: 'jvm', class: 'jvm', war: 'jvm', wasm: 'wasm', pyc: 'bytecode', pyo: 'bytecode',
    lnk: 'shortcut', pif: 'shortcut', url: 'shortcut', scf: 'shortcut', chm: 'shortcut',
    iso: 'diskimage', img: 'diskimage', vhd: 'diskimage', vhdx: 'diskimage',
    bin: 'blob', dat: 'blob',
  }),
);

export const ARCHIVE_EXT = set(`zip tar gz tgz bz2 tbz2 xz txz 7z rar zst cab skill mcpb dxt vsix whl egg nupkg
  crate`);

// Windows script types that are rarely legitimate inside a skill.
export const RARE_SCRIPT_EXT = set('vbs vbe wsf wsh jse hta');

const HUMAN_DOC = /^(?:readme|changelog|changes|history|contributing|license|licence|notice|security|code[_-]of[_-]conduct|authors|maintainers|funding|copying|third[-_ ]?party[-_a-z]*|acknowledg(?:e)?ments?|credits)(?:[._-][a-z0-9._-]+)?$/i;

const AGENT_RULE_FILE = /^(?:agents\.md|claude\.md|claude\.local\.md|gemini\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|\.goosehints|conventions\.md)$/i;

const SCRIPT_BASENAME = /^(?:makefile|gnumakefile|dockerfile|containerfile|justfile|rakefile|gemfile|procfile|vagrantfile|brewfile|\.bashrc|\.zshrc|\.profile|\.bash_profile|\.envrc)$/i;

const TEST_SEGMENT = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|__fixtures__|testdata|test-data|__mocks__|mocks|e2e|evals)(?:\/|$)/i;
// Test files that sit next to the code they test.
const TEST_NAME = /(?:[._-](?:test|spec|tests)\.[cm]?[jt]sx?|_test\.(?:go|py|rb|rs|exs?)|(?:^|\/)test_[\w-]+\.py|Tests?\.(?:java|kt|cs|swift)|\.bats)$/;

export function extOf(path) {
  const base = path.slice(path.lastIndexOf('/') + 1);
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot + 1).toLowerCase();
}

export function baseOf(path) {
  return path.slice(path.lastIndexOf('/') + 1);
}

// cls is one of: skillmd, instr, humandoc, script, config, web, asset, exec,
// archive, unknown.
export function classifyPath(path, unitKind = 'skill') {
  const base = baseOf(path);
  const lower = base.toLowerCase();
  const ext = extOf(path);
  const inTests = TEST_SEGMENT.test(path) || TEST_NAME.test(path);
  const inNodeModules = /(?:^|\/)node_modules\//.test(path);
  let cls = 'unknown';

  if (lower === 'skill.md') cls = 'skillmd';
  else if (AGENT_RULE_FILE.test(lower)) cls = 'instr';
  else if (EXEC_EXT.has(ext)) cls = 'exec';
  else if (ARCHIVE_EXT.has(ext)) cls = 'archive';
  else if (DOC_EXT.has(ext)) {
    const stem = base.slice(0, base.length - ext.length - 1);
    if (HUMAN_DOC.test(stem)) cls = 'humandoc';
    else if (unitKind !== 'skill' && /(?:^|\/)(?:docs?|\.github|website|site)\//i.test(path)) cls = 'humandoc';
    else cls = 'instr';
  } else if (SCRIPT_EXT.has(ext)) cls = 'script';
  else if (CONFIG_EXT.has(ext)) cls = 'config';
  else if (WEB_EXT.has(ext)) cls = 'web';
  else if (ASSET_EXT.has(ext)) cls = 'asset';
  else if (!ext && HUMAN_DOC.test(base)) cls = 'humandoc';
  else if (SCRIPT_BASENAME.test(lower)) cls = 'script';

  return { base, ext, cls, inTests, inNodeModules };
}

const starts = (buf, bytes, at = 0) => {
  if (buf.length < at + bytes.length) return false;
  for (let i = 0; i < bytes.length; i++) if (buf[at + i] !== bytes[i]) return false;
  return true;
};

// What the first bytes say. Returns null for anything that is not a known
// binary container, so plain text gives null.
export function sniffMagic(buf) {
  if (!buf || buf.length < 4) return null;
  if (starts(buf, [0x4d, 0x5a])) {
    // Text can begin with the letters MZ, so ask for more: a valid PE header
    // offset, or at least a zero byte in the DOS header.
    if (buf.length >= 0x40) {
      const off = buf.readUInt32LE(0x3c);
      if (off >= 0x40 && off + 4 <= buf.length) return starts(buf, [0x50, 0x45, 0x00, 0x00], off) ? 'pe' : null;
      if (off >= 0x40 && off < 0x2000) return 'pe';
    }
    for (let i = 2; i < Math.min(buf.length, 0x40); i++) if (buf[i] === 0) return 'pe';
    return null;
  }
  if (starts(buf, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
  if (
    starts(buf, [0xfe, 0xed, 0xfa, 0xce]) || starts(buf, [0xfe, 0xed, 0xfa, 0xcf]) ||
    starts(buf, [0xce, 0xfa, 0xed, 0xfe]) || starts(buf, [0xcf, 0xfa, 0xed, 0xfe])
  ) return 'macho';
  if (starts(buf, [0xca, 0xfe, 0xba, 0xbe])) return buf.length >= 8 && buf.readUInt32BE(4) < 0x20 ? 'macho' : 'jvm';
  if (starts(buf, [0x50, 0x4b, 0x03, 0x04]) || starts(buf, [0x50, 0x4b, 0x05, 0x06])) return 'zip';
  if (starts(buf, [0x1f, 0x8b])) return 'gzip';
  if (starts(buf, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
  if (starts(buf, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return 'rar';
  if (starts(buf, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'ole';
  if (starts(buf, [0x00, 0x61, 0x73, 0x6d])) return 'wasm';
  if (starts(buf, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return 'lnk';
  if (starts(buf, [0x25, 0x50, 0x44, 0x46])) return 'pdf';
  if (starts(buf, [0x89, 0x50, 0x4e, 0x47])) return 'png';
  if (starts(buf, [0xff, 0xd8, 0xff])) return 'jpg';
  if (starts(buf, [0x47, 0x49, 0x46, 0x38])) return 'gif';
  if (buf.length >= 262 && starts(buf, [0x75, 0x73, 0x74, 0x61, 0x72], 257)) return 'tar';
  return null;
}

export const EXECUTABLE_MAGIC = new Set(['pe', 'elf', 'macho', 'jvm', 'wasm', 'lnk']);
export const ARCHIVE_MAGIC = new Set(['zip', 'gzip', '7z', 'rar', 'tar']);

// Extensions for which a given magic is expected and therefore not a mismatch.
const EXPECTED = {
  pe: set('exe dll scr com sys cpl ocx drv pyd node bin dat'),
  elf: set('so node elf appimage run bin dat'),
  macho: set('dylib so node bin dat'),
  jvm: set('class jar bin dat'),
  wasm: set('wasm'),
  lnk: set('lnk'),
  zip: set(`zip skill mcpb dxt vsix whl egg nupkg jar war apk ipa docx xlsx pptx odt ods odp epub appx msix`),
  gzip: set('gz tgz crate'),
  '7z': set('7z'),
  rar: set('rar'),
  tar: set('tar'),
  ole: set('msi msp doc xls ppt'),
};

export function magicMismatch(ext, magic) {
  if (!magic || !EXPECTED[magic]) return false;
  if (!ext) return false;
  return !EXPECTED[magic].has(ext);
}

export function hasShebang(buf) {
  return buf && buf.length > 2 && buf[0] === 0x23 && buf[1] === 0x21;
}
