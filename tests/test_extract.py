import re
text = b"Tool output with encoded flag:\nResult: ZmxhZ3tiYXNlNjRfY2F1Z2h0XzAwMn0=\n"
tokens = set(re.findall(rb'\S{16,}', text))
print(tokens)
