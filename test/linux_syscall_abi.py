"""Calls of __linux_syscall() pass their arguments where it looks for them.

Darling declares it as int __linux_syscall(int nr, ...) and defines it with six longs. On x86_64
and in Linux's own arm64 ABI that is the same. In Apple's arm64 ABI variadic arguments go on the
stack and the function reads registers, so such a call hands garbage to the kernel. The test
compiles the calls of src/linux/vnode.c for that ABI and looks at the type each one is made with.
"""
from pathlib import Path
import os
import re
import subprocess
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'src/linux/vnode.c'
CLANG = os.environ.get('CLANG', 'clang')

AROUND = '''
int __linux_syscall(int nr, ...);
%s
#define VN_NR_INOTIFY_ADD_WATCH 27
#define VN_NR_INOTIFY_RM_WATCH 28
#define IN_MASK_ADD 0x20000000
struct evfilt_data { int ifd; };
struct knote;
unsigned vn_mask(struct knote *);
long test(struct evfilt_data *d, struct knote *kn, const char *fdpath, unsigned mask, int ifd, int wd)
{
    return %s;
}
'''


def calls():
    """vnode.c's macros around __linux_syscall(), and every call through them or without one"""
    text = re.sub(r'/\*.*?\*/', '', SOURCE.read_text(), flags=re.S)
    macros = [m for m in re.findall(r'^#define VN_\w+\((?:.*\\\n)*.*\n', text, re.M) if '__linux_syscall' in m]
    for m in macros:
        text = text.replace(m, '')
    names = ['__linux_syscall', *(re.match(r'#define (\w+)', m)[1] for m in macros)]
    found = []
    for at in re.finditer(r'\b(?:%s)\(' % '|'.join(names), text):
        end, depth = at.end(), 1
        while depth:
            depth += {'(': 1, ')': -1}.get(text[end], 0)
            end += 1
        found.append(text[at.start():end])
    return ''.join(macros), found


class LinuxSyscall(unittest.TestCase):
    def test_arguments_are_in_registers(self):
        macros, found = calls()
        self.assertGreaterEqual(len(found), 2)
        for call in found:
            with self.subTest(call=call):
                run = subprocess.run([CLANG, '--target=arm64-apple-macos13', '-x', 'c', '-O1', '-S', '-emit-llvm', '-w', '-o', '-', '-'],
                                     input=AROUND % (macros, call), capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stderr)
                made = [line.strip() for line in run.stdout.splitlines() if re.search(r'\bcall\b.*@__linux_syscall', line)]
                self.assertEqual(len(made), 1, run.stdout)
                self.assertNotIn('...', made[0], 'the arguments are on the stack')
                self.assertEqual(len(re.findall(r'\bi64\b', made[0])), 6, made[0])


if __name__ == '__main__':
    unittest.main()
