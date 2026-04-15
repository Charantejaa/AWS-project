import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from local_server import rag_engine

rag_engine.load_and_chunk_policies('policies')
rag_engine.train()

print(f"Total chunks: {len(rag_engine.chunks)}")
for i, c in enumerate(rag_engine.chunks):
    print(f"Chunk {i}: section={c.get('section', '')}, length={len(c.get('text', ''))}")
    if i < 3:
        print(f"  Snippet: {c.get('text', '')[:100]}")

res = rag_engine.retrieve("What is the expense reimbursement process?", top_k=3)
print(f"\nSearch results:")
for r in res:
    print(f"  Score: {r['score']} - {r['section']} - {r['text'][:50]}")
