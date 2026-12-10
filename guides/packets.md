# Offline packet captures

Use Wireshark or its command-line tools, `capinfos` and `tshark`, to inspect a supplied PCAP or PCAPNG.

## Establish what the capture contains

```sh
capinfos -a -e -c ./capture.pcap
tshark -n -r ./capture.pcap -q -z io,phs
```

Record the earliest and latest timestamps, packet count, and protocols. The `-n` flag disables name resolution so addresses appear as recorded.

## Build a DNS timeline

```sh
tshark -n -r ./capture.pcap -Y dns -T fields \
  -e frame.number -e frame.time_epoch -e dns.id \
  -e dns.flags.response -e dns.qry.name -e dns.a
```

Read the tab-separated columns as frame number, Unix timestamp, transaction ID, response flag, query name, and IPv4 answer. A query typically has an empty answer column. When matching a response, check the endpoints and timing as well as the transaction ID, which can recur in a capture.

In Wireshark, use the `dns` display filter, then select the frame and expand the DNS layer. Keep the frame numbers in your notes so someone else can open the same evidence.

Some Ubuntu releases restrict where TShark can read capture files. If TShark reports a permission error for a file you own, try a working copy in a private directory under `/tmp`.

Try [A short DNS trace](../practice/README.md#a-short-dns-trace). See the [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) and [DNS field reference](https://www.wireshark.org/docs/dfref/d/dns.html).
