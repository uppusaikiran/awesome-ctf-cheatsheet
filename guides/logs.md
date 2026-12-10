# Logs and timelines

Use jq to inspect JSON Lines, where each line contains a separate JSON event. Begin by checking which timestamp, request ID, and status fields are available.

## Count HTTP statuses

```sh
jq -r '.status // "missing"' ./events.jsonl | sort | uniq -c
```

Keep missing values visible. If several records lack a status, investigate their event type before treating them as successful or failed requests.

## Reconstruct a request

```sh
jq -r --arg id req-170 '
  select(.request_id == $id)
  | [.ts, .status, .path]
  | @tsv
' ./events.jsonl | LC_ALL=C sort
```

The pipeline sorts timestamps correctly when the data uses the same UTC format and precision. Normalize mixed offsets or compare numeric timestamps first. Use the request ID to keep unrelated events on the same URL out of the timeline.

A log records what the application observed. Preserve original line numbers or event IDs alongside your timeline so others can check the source record.

Try [Out-of-order incident](../practice/README.md#out-of-order-incident). See the [jq manual](https://jqlang.org/manual/) for streaming and input options.
