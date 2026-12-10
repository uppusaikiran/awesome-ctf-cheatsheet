# Binary literacy

Use static inspection to describe a supplied binary before deciding whether it needs further analysis. Record the file's digest, format, architecture, and the evidence for each conclusion.

## Read headers and symbols

On Linux with GNU binutils, use these commands on an ELF sample:

```sh
file ./sample
readelf -h ./sample
readelf -S ./sample
readelf --syms ./sample
```

Look for the ELF class and machine in the header. Sections organize the file for tools such as linkers and debuggers. A stripped binary may omit a full symbol table while still exposing dynamic symbols. On macOS with the developer tools installed, `otool -hv ./sample` displays the header of a Mach-O file.

## Find a known string

Create a benign local sample if you want to practice with something predictable:

```sh
printf '%s\n' '#include <stdio.h>' 'int main(void) { puts("field-guide"); }' > sample.c
cc -o sample sample.c
strings ./sample | grep -F 'field-guide'
```

Expect a line containing `field-guide`. A matching string is evidence that bytes exist in the file. Establishing when the program uses them takes more context.
