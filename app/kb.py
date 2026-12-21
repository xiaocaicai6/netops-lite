"""知识库：文档导入切块 + 检索（Ollama 向量优先，BM25 降级）。

v1.9.2 起检索合并结构化知识条目（巡检草稿入库/对话笔记，见
app/knowledge.py）：已入库条目与手册片段统一排序，结构化条目
加权优先（自己的处置经验比手册更贴现场）；结果带 source_type
（manual=手册 / knowledge_entry=结构化条目）与来源标签，Agent
引用时明示来源。老手册条目无结构化字段，平滑兼容。

导入支持 pdf（pypdf 提取文本）/ txt / md，按约 800 字切块、重叠 100 字。
向量化：统一走当前大模型通道（v1.8.1 多通道口径，与 Agent/草案一致）；
当前通道为 Ollama 时调用其 /api/embeddings（模型取
settings.kb_embedding_model，地址取当前通道 base_url）；当前通道为云端
提供方、Ollama 不可用或模型未下载时自动降级为 BM25 关键词检索，
embed_status 标记为 'bm25'，
不阻塞导入。检索时有向量且查询向量化成功走余弦相似度；未向量化的文档
用 BM25 补充召回；向量化失败时整体降级 BM25，保证知识库始终可查。
错误处理约定：不支持的类型/空文件/提取不到文本/文档不存在抛 ValueError（中文）。
"""
import io
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

import httpx

from . import db, llm

_CHUNK_SIZE = 800
_CHUNK_OVERLAP = 100
_SUPPORTED_EXTS = {".pdf", ".txt", ".md", ".markdown", ".text"}


# ---------------------------------------------------------------- 文本提取与切块

def _extract_text(name: str, data: bytes) -> tuple[str, str]:
    """返回 (文本, filetype)。不支持/提取失败抛 ValueError。"""
    lower = (name or "").lower()
    ext = "." + lower.rsplit(".", 1)[-1] if "." in lower else ""
    if ext not in _SUPPORTED_EXTS:
        raise ValueError(
            f"不支持的文件类型：{name or '（无文件名）'}，仅支持 PDF / TXT / Markdown"
        )
    if not data:
        raise ValueError("文件为空，无法导入")
    if ext == ".pdf":
        try:
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(data))
            pages = [(page.extract_text() or "") for page in reader.pages]
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"PDF 解析失败：{e}") from e
        text = "\n".join(pages).strip()
        if not text:
            raise ValueError(
                "未能从 PDF 提取到文本（可能是扫描版/图片型 PDF，需先 OCR 后再导入）"
            )
        return text, "pdf"
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            text = data.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = data.decode("utf-8", errors="replace")
    text = text.strip()
    if not text:
        raise ValueError("文件内容为空，无法导入")
    return text, "md" if ext in (".md", ".markdown") else "txt"


def _chunk_text(text: str, size: int = _CHUNK_SIZE,
                overlap: int = _CHUNK_OVERLAP) -> list[str]:
    """约 size 字切块、重叠 overlap 字，优先在段落/句末断开。"""
    text = text.strip()
    if not text:
        return []
    chunks = []
    start = 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):
            # 在后半段找最近的段落/句末边界，避免把句子切碎
            floor = start + size // 2
            boundary = max(
                text.rfind("\n", floor, end),
                text.rfind("。", floor, end),
                text.rfind("；", floor, end),
                text.rfind(". ", floor, end),
            )
            if boundary > start:
                end = boundary + 1
        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end >= len(text):
            break
        start = max(end - overlap, start + 1)
    return chunks


# ---------------------------------------------------------------- Ollama embedding

def _is_local_url(url: str) -> bool:
    """本地/内网地址直连不走系统代理（同 app/llm.py 的 _http 策略）。"""
    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost", "") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def _ollama_base(fernet_key) -> str:
    """向量化地址：统一走当前大模型通道。

    当前通道是 Ollama 才有 /api/embeddings，返回其 base_url（去 /v1 后缀）；
    当前通道为云端提供方时返回空串，调用方降级 BM25——不偷用其他通道，
    保证数据去向与当前通道一致、切换行为可预期。无 fernet_key（只读/
    后台无密钥）时仍可读通道的 provider/base_url（不涉及 Key 解密）。
    """
    try:
        config = llm.get_llm_config(fernet_key or b"")
    except Exception:  # noqa: BLE001 - 配置异常时降级 BM25
        return ""
    if config.get("provider") != "ollama":
        return ""
    base = (config.get("base_url") or "").strip().rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3]
    return base


def _embed(text: str, base: str, model: str, timeout: float = 30) -> list[float]:
    """调 Ollama /api/embeddings 向量化一段文本，失败抛异常由调用方降级。"""
    url = f"{base}/api/embeddings"
    with httpx.Client(trust_env=not _is_local_url(url)) as client:
        resp = client.post(url, json={"model": model, "prompt": text}, timeout=timeout)
    if resp.status_code != 200:
        raise RuntimeError(f"Ollama embedding 返回 HTTP {resp.status_code}：{resp.text[:200]}")
    embedding = resp.json().get("embedding")
    if not isinstance(embedding, list) or not embedding:
        raise RuntimeError("Ollama embedding 响应中无向量数据")
    return [float(x) for x in embedding]


def _try_embed_all(chunks: list[str], fernet_key) -> list[list[float]] | None:
    """尝试为全部切块向量化；任一失败返回 None（整体降级 BM25，保证一致性）。"""
    model = (db.get_settings().get("kb_embedding_model") or "").strip()
    if not model:
        return None
    base = _ollama_base(fernet_key)
    if not base:
        return None  # 当前通道非 Ollama：降级 BM25（见 _ollama_base 说明）
    try:
        # 第一块用较短超时快速探活，避免 Ollama 未启动时长时间等待
        embeddings = [_embed(chunks[0], base, model, timeout=15)]
        for chunk in chunks[1:]:
            embeddings.append(_embed(chunk, base, model, timeout=60))
    except Exception:  # noqa: BLE001 - 降级 BM25 是预期路径
        return None
    return embeddings


# ---------------------------------------------------------------- 导入 / 列表 / 删除

def ingest(name: str, data: bytes, fernet_key=None) -> dict:
    """导入文档：解析、切块、（尝试）向量化并落库。

    返回 {doc_id, name, chunk_count, embed_status}，
    embed_status='embedded' 表示已向量化，'bm25' 表示降级关键词检索。
    """
    text, filetype = _extract_text(name, data)
    chunks = _chunk_text(text)
    if not chunks:
        raise ValueError("未能从文件中提取到有效文本，无法导入")
    embeddings = _try_embed_all(chunks, fernet_key)
    embed_status = "embedded" if embeddings else "bm25"
    doc_id = db.execute(
        "INSERT INTO kb_docs(name, filetype, size, chunk_count, embed_status, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (name, filetype, len(data), len(chunks), embed_status, db.now_iso()),
    )
    for idx, chunk in enumerate(chunks):
        embedding_json = db.dumps(embeddings[idx]) if embeddings else ""
        db.execute(
            "INSERT INTO kb_chunks(doc_id, idx, content, embedding_json) VALUES (?, ?, ?, ?)",
            (doc_id, idx, chunk, embedding_json),
        )
    db.audit("", "知识库导入",
             f"导入文档「{name}」：{len(chunks)} 个切块，检索方式 {embed_status}")
    return {"doc_id": doc_id, "name": name, "chunk_count": len(chunks),
            "embed_status": embed_status}


def list_docs() -> list[dict]:
    """知识库文档列表（新导入在前）。"""
    return db.query(
        "SELECT id, name, filetype, size, chunk_count, embed_status, created_at"
        " FROM kb_docs ORDER BY id DESC"
    )


def delete_doc(doc_id: int) -> dict:
    """删除文档及其全部切块。文档不存在抛 ValueError。"""
    doc = db.query_one("SELECT id, name FROM kb_docs WHERE id=?", (doc_id,))
    if doc is None:
        raise ValueError(f"知识库文档不存在：id={doc_id}")
    db.execute("DELETE FROM kb_chunks WHERE doc_id=?", (doc_id,))
    db.execute("DELETE FROM kb_docs WHERE id=?", (doc_id,))
    db.audit("", "知识库删除", f"删除文档「{doc['name']}」（id={doc_id}）")
    return {"ok": True, "doc_id": doc_id, "name": doc["name"]}


# ---------------------------------------------------------------- 检索

def _tokenize(text: str) -> list[str]:
    """分词：英文/数字按词，中文按双字切分（bigram），单字中文保留 unigram。"""
    tokens = []
    for word in re.findall(r"[a-z0-9]+", (text or "").lower()):
        if len(word) >= 2 or word.isdigit():
            tokens.append(word)
    for run in re.findall(r"[一-鿿]+", text or ""):
        if len(run) == 1:
            tokens.append(run)
        else:
            tokens.extend(run[i:i + 2] for i in range(len(run) - 1))
    return tokens


def _bm25_scores(query_tokens: list[str], chunks: list[dict]) -> dict[int, float]:
    """BM25 打分，返回 {chunks 下标: 分数}（仅含 >0 的）。"""
    if not query_tokens or not chunks:
        return {}
    doc_tokens = [_tokenize(c["content"]) for c in chunks]
    avg_len = sum(len(t) for t in doc_tokens) / len(doc_tokens) or 1
    df = Counter()
    for tokens in doc_tokens:
        df.update(set(tokens))
    total = len(chunks)
    k1, b = 1.5, 0.75
    scores = {}
    for idx, tokens in enumerate(doc_tokens):
        if not tokens:
            continue
        tf = Counter(tokens)
        score = 0.0
        for token in set(query_tokens):
            freq = tf.get(token, 0)
            if not freq:
                continue
            idf = math.log(1 + (total - df[token] + 0.5) / (df[token] + 0.5))
            denom = freq + k1 * (1 - b + b * len(tokens) / avg_len)
            score += idf * freq * (k1 + 1) / denom
        if score > 0:
            scores[idx] = score
    return scores


def _cosine(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return dot / norm if norm else 0.0


def _search_docs(query: str, top_k: int = 5, fernet_key=None) -> list[dict]:
    """检索知识库，返回 [{doc_name, chunk_idx, content, score}]（按相关度降序）。

    有向量且查询向量化成功时走余弦相似度，未向量化文档用 BM25 补充召回
    （分数归一到 0~1 与余弦可比）；无向量或向量化失败时整体走 BM25。
    """
    query = (query or "").strip()
    if not query:
        return []
    top_k = max(1, min(int(top_k or 5), 50))
    chunks = db.query(
        "SELECT c.doc_id, c.idx, c.content, c.embedding_json, d.name AS doc_name"
        " FROM kb_chunks c JOIN kb_docs d ON d.id = c.doc_id ORDER BY c.id"
    )
    if not chunks:
        return []

    embedded = [i for i, c in enumerate(chunks) if c.get("embedding_json")]
    results: list[tuple[int, float]] = []
    if embedded:
        model = (db.get_settings().get("kb_embedding_model") or "").strip()
        query_vec = None
        if model:
            try:
                query_vec = _embed(query, _ollama_base(fernet_key), model, timeout=15)
            except Exception:  # noqa: BLE001 - 降级 BM25
                query_vec = None
        if query_vec:
            for i in embedded:
                vec = db.loads(chunks[i]["embedding_json"], [])
                score = _cosine(query_vec, vec) if isinstance(vec, list) else 0.0
                if score > 0:
                    results.append((i, score))
            # 未向量化的文档用 BM25 补充召回，分数归一后与余弦合并排序
            plain = [i for i in range(len(chunks)) if i not in set(embedded)]
            if plain:
                bm25 = _bm25_scores(_tokenize(query), [chunks[i] for i in plain])
                for j, score in bm25.items():
                    results.append((plain[j], score / (score + 3)))
            results.sort(key=lambda x: x[1], reverse=True)
            return [_result(chunks[i], score) for i, score in results[:top_k]]

    bm25 = _bm25_scores(_tokenize(query), chunks)
    ranked = sorted(bm25.items(), key=lambda x: x[1], reverse=True)[:top_k]
    return [_result(chunks[i], score) for i, score in ranked]


def _result(chunk: dict, score: float) -> dict:
    return {
        "doc_id": chunk["doc_id"],
        "doc_name": chunk["doc_name"],
        "chunk_idx": chunk["idx"],
        "content": chunk["content"],
        "score": round(float(score), 4),
        "source_type": "manual",
        "source": "manual",
        "source_label": "手册",
        "entry_id": None,
    }


# 结构化条目相对手册片段的加权：自己的处置经验优先于手册泛述
_ENTRY_BOOST = 1.25


def search(query: str, top_k: int = 5, fernet_key=None) -> list[dict]:
    """统一检索：手册片段 + 已入库结构化条目合并排序（条目优先）。

    无结构化条目命中时与旧行为完全一致（分数/排序不变）；有命中时
    手册 BM25 分归一到 0~1（向量余弦本就是 0~1）后与条目归一分
    比较，条目分乘 _ENTRY_BOOST。草稿/已忽略条目不参与。
    """
    top_k = max(1, min(int(top_k or 5), 50))
    docs = _search_docs(query, top_k=top_k, fernet_key=fernet_key)
    try:
        from . import knowledge
        entries = knowledge.search_entries(query, top_k=top_k)
    except Exception:  # noqa: BLE001 - 条目检索失败不影响手册检索
        entries = []
    if not entries:
        return docs
    merged = []
    for hit in docs:
        score = hit.get("score") or 0
        normalized = score / (score + 3) if score > 1 else score
        merged.append((normalized, 0, hit))
    for hit in entries:
        merged.append(((hit.get("score") or 0) * _ENTRY_BOOST, 1, hit))
    merged.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return [hit for _score, _pri, hit in merged[:top_k]]
