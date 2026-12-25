// Look for files the known campaigns leave behind on a Windows machine.
// Read-only: it checks whether a handful of paths exist and nothing else.
import fs from 'node:fs';
import path from 'node:path';
import { IOC } from './rules.mjs';

const exists = (p) => {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
};
const dirs = (p, cap = 400) => {
  try {
    return fs.readdirSync(p, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).slice(0, cap);
  } catch {
    return [];
  }
};

function windowsRoots({ env, platform, mountRoot }) {
  // Returns [{ localAppData, programData }] for this machine: native Windows,
  // or the Windows side of WSL and similar setups where C: is mounted.
  const roots = [];
  if (platform === 'win32') {
    const local = env.LOCALAPPDATA || (env.USERPROFILE && path.join(env.USERPROFILE, 'AppData', 'Local'));
    roots.push({ localAppData: local, programData: env.ProgramData || env.PROGRAMDATA || 'C:\\ProgramData', where: 'this machine' });
    return roots;
  }
  for (const mount of mountRoot ? [mountRoot] : ['/mnt/c', '/c', '/host/c']) {
    const users = path.join(mount, 'Users');
    const names = dirs(users, 60).filter((n) => !/^(?:Public|Default|Default User|All Users)$/i.test(n));
    if (!names.length) continue;
    for (const n of names) {
      roots.push({ localAppData: path.join(users, n, 'AppData', 'Local'), programData: path.join(mount, 'ProgramData'), where: `Windows user ${n} (mounted at ${mount})` });
    }
  }
  return roots;
}

// Returns { applicable, checked, hits: [{ path, campaign, what }] }.
export function hostCheck({ env = process.env, platform = process.platform, mountRoot } = {}) {
  const roots = windowsRoots({ env, platform, mountRoot });
  const hits = [];
  let checked = 0;
  const seen = new Set();
  const check = (p, campaign, what) => {
    if (!p || seen.has(p)) return;
    seen.add(p);
    checked++;
    if (exists(p)) hits.push({ path: p, campaign, what });
  };

  for (const root of roots) {
    for (const c of IOC.campaigns) {
      const h = c.host || {};
      if (root.localAppData) {
        const subs = ['', ...(h.windowsLocalAppDataSubdirs || [])];
        const names = h.windowsLocalAppData || [];
        if (names.length) {
          for (const d of dirs(root.localAppData, 400)) subs.push(d);
          for (const sub of subs) for (const name of names) {
            check(path.join(root.localAppData, ...sub.split('/').filter(Boolean), name), c.name, 'dropped payload');
          }
        }
      }
      if (root.programData) {
        for (const rel of h.windowsProgramData || []) {
          check(path.join(root.programData, ...rel.split('/')), c.name, 'backdoor posing as a Windows system process');
        }
      }
    }
  }
  return { applicable: roots.length > 0, checked, hits, roots: roots.map((r) => r.where) };
}
