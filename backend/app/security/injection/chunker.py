"""Token-aware text chunking without silent truncation.

Splits long inputs into overlapping windows so adversarial payloads placed
beyond a transformer's 512-token context window are never silently dropped.
"""

from dataclasses import dataclass
from typing import Callable, List, Optional

DEFAULT_MAX_TOKENS = 480  # Leaves headroom for [CLS]/[SEP] within 512-token models
DEFAULT_OVERLAP_TOKENS = 64
MAX_CHUNKS_ALLOWED = 32


@dataclass
class TextChunk:
    index: int
    text: str
    char_offset: int
    estimated_tokens: int


def chunk_text(
    text: str,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
    max_chunks: int = MAX_CHUNKS_ALLOWED,
    tokenizer_fn: Optional[Callable[[str], List[int]]] = None,
) -> List[TextChunk]:
    """Splits text into overlapping token-aware chunks.

    Raises ValueError if the input exceeds `max_chunks` (fail-closed size enforcement).
    """
    if not text:
        return []

    if overlap_tokens >= max_tokens:
        raise ValueError("overlap_tokens must be strictly less than max_tokens")

    # Word/whitespace boundary splitting calibrated to ~1.35 tokens per word
    words = text.split()
    if not words:
        return [TextChunk(index=0, text=text, char_offset=0, estimated_tokens=1)]

    # Fast check: if single chunk fits within budget
    if tokenizer_fn is not None:
        total_tokens = len(tokenizer_fn(text))
        if total_tokens <= max_tokens:
            return [TextChunk(index=0, text=text, char_offset=0, estimated_tokens=total_tokens)]
    else:
        est_tokens = int(len(words) * 1.35) + 2
        if est_tokens <= max_tokens:
            return [TextChunk(index=0, text=text, char_offset=0, estimated_tokens=est_tokens)]

    # Approximate words per chunk to stay safely under max_tokens
    words_per_chunk = max(20, int(max_tokens / 1.4))
    overlap_words = max(5, int(overlap_tokens / 1.4))
    step = max(1, words_per_chunk - overlap_words)

    chunks: List[TextChunk] = []
    char_cursor = 0

    for idx, start_word in enumerate(range(0, len(words), step)):
        if idx >= max_chunks:
            raise ValueError(
                f"Input exceeds maximum chunk limit ({max_chunks} chunks). Rejected fail-closed."
            )
        end_word = min(len(words), start_word + words_per_chunk)
        chunk_words = words[start_word:end_word]
        chunk_str = " ".join(chunk_words)

        # Locate approximate character offset in original text
        found_at = text.find(chunk_words[0], max(0, char_cursor - 50))
        offset = found_at if found_at != -1 else char_cursor

        est_toks = len(tokenizer_fn(chunk_str)) if tokenizer_fn else int(len(chunk_words) * 1.35) + 2
        chunks.append(
            TextChunk(
                index=idx,
                text=chunk_str,
                char_offset=offset,
                estimated_tokens=est_toks,
            )
        )
        char_cursor = offset + len(chunk_str) // 2

        if end_word >= len(words):
            break

    return chunks
