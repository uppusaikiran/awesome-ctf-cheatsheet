# Your first CTF challenge

A capture-the-flag challenge asks you to solve a task and submit a short answer called a flag. The prompt may specify a format such as `flag{example}`. Follow the event's rules, especially its scope and rules for sharing writeups.

## Work through one file

Try [Two layers deep](../practice/README.md#two-layers-deep). It uses a supplied text file and Python 3.

1. Read the prompt and predict what the final answer should look like.
2. Inspect the input. The character set and length suggest a possible encoding.
3. Apply one transformation and inspect the output before choosing the next.
4. Compare the final bytes with the expected flag format.
5. Record the original input, the order of transformations, and the result.

If you get stuck, write one question that your next step can answer. For example, “Does this input decode as valid Base64?” gives you a result you can verify even if it leads to another format.

## Choose the next challenge

Try [Mystery attachment](../practice/README.md#mystery-attachment) for file signatures or [Out-of-order incident](../practice/README.md#out-of-order-incident) for log analysis. Capture the input and observations in the [challenge notes template](../templates/challenge-notes.md).
