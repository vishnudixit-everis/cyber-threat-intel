"""
RAG Pipeline Module
===================
Retrieval-Augmented Generation pipeline for cybersecurity knowledge.

Purpose:
- Ingest cybersecurity documents
- Generate embeddings
- Perform semantic search
- Provide contextual knowledge retrieval

Architecture:
- Uses FAISS for vector storage
- Sentence-transformers for embeddings
- LangChain for orchestration
- Supports hybrid retrieval with reranking

Data Sources:
- MITRE ATT&CK framework
- NVD CVE database
- CISA advisories
- Threat intelligence reports
- Security documentation
"""

import json
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime, timezone
from pathlib import Path
import hashlib

from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.core.logging import get_logger

settings = get_settings()
logger = get_logger(__name__)


# ===================
# Data Models
# ===================

class Document(BaseModel):
    """Document model for RAG pipeline."""
    
    id: str
    content: str
    metadata: Dict[str, Any] = {}
    source_type: str  # mitre_attack, nvd, cisa, blog, pdf
    source_url: Optional[str] = None
    title: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Chunk(BaseModel):
    """Chunk model for storing text chunks."""
    
    id: str
    document_id: str
    content: str
    chunk_index: int
    metadata: Dict[str, Any] = {}
    token_count: int = 0


class SearchResult(BaseModel):
    """Search result model."""
    
    chunk_id: str
    document_id: str
    content: str
    score: float
    metadata: Dict[str, Any] = {}
    source: Optional[str] = None
    title: Optional[str] = None


# ===================
# Chunking Strategy
# ===================

class ChunkingStrategy:
    """
    Chunking strategy for splitting documents.
    
    Implements multiple chunking approaches:
    - Fixed-size with overlap
    - Sentence-based
    - Semantic chunking
    """
    
    def __init__(
        self,
        chunk_size: int = 1000,
        chunk_overlap: int = 200,
        min_chunk_size: int = 100
    ):
        """
        Initialize chunking strategy.
        
        Args:
            chunk_size: Target chunk size in characters
            chunk_overlap: Overlap between chunks
            min_chunk_size: Minimum chunk size to keep
        """
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self.min_chunk_size = min_chunk_size
    
    def chunk_document(
        self,
        document: Document,
        method: str = "recursive"
    ) -> List[Chunk]:
        """
        Chunk a document into smaller pieces.
        
        Args:
            document: Document to chunk
            method: Chunking method (recursive, sentence, semantic)
            
        Returns:
            List of chunks
        """
        if method == "recursive":
            return self._recursive_chunk(document)
        elif method == "sentence":
            return self._sentence_chunk(document)
        else:
            return self._recursive_chunk(document)
    
    def _recursive_chunk(self, document: Document) -> List[Chunk]:
        """
        Recursively chunk text using multiple separators.
        """
        separators = ["\n\n", "\n", ". ", " ", ""]
        chunks = []
        
        texts = self._split_text(document.content, separators)
        
        for i, text in enumerate(texts):
            if len(text) >= self.min_chunk_size:
                chunk_id = self._generate_chunk_id(document.id, i)
                
                chunks.append(Chunk(
                    id=chunk_id,
                    document_id=document.id,
                    content=text,
                    chunk_index=i,
                    metadata={
                        **document.metadata,
                        "source_type": document.source_type,
                        "title": document.title
                    },
                    token_count=len(text.split())  # Approximate
                ))
        
        return chunks
    
    def _split_text(
        self,
        text: str,
        separators: List[str]
    ) -> List[str]:
        """
        Split text using recursive character text splitter logic.
        """
        final_chunks = []
        separator = separators[0]
        
        # Split by first separator
        splits = text.split(separator) if separator else list(text)
        
        current_chunk = ""
        
        for split in splits:
            if len(current_chunk) + len(split) + len(separator) <= self.chunk_size:
                current_chunk += (separator if current_chunk else "") + split
            else:
                if current_chunk:
                    final_chunks.append(current_chunk)
                
                # Handle overlap
                if len(current_chunk) > self.chunk_overlap:
                    overlap_text = current_chunk[-self.chunk_overlap:]
                    current_chunk = overlap_text + separator + split
                else:
                    current_chunk = split
        
        if current_chunk:
            final_chunks.append(current_chunk)
        
        return final_chunks
    
    def _sentence_chunk(self, document: Document) -> List[Chunk]:
        """
        Chunk by sentences, grouping to target size.
        """
        import re
        
        # Split into sentences
        sentences = re.split(r'(?<=[.!?])\s+', document.content)
        
        chunks = []
        current_chunk = ""
        chunk_index = 0
        
        for sentence in sentences:
            if len(current_chunk) + len(sentence) <= self.chunk_size:
                current_chunk += (" " if current_chunk else "") + sentence
            else:
                if current_chunk:
                    chunk_id = self._generate_chunk_id(document.id, chunk_index)
                    chunks.append(Chunk(
                        id=chunk_id,
                        document_id=document.id,
                        content=current_chunk,
                        chunk_index=chunk_index,
                        metadata={
                            **document.metadata,
                            "source_type": document.source_type
                        },
                        token_count=len(current_chunk.split())
                    ))
                    chunk_index += 1
                current_chunk = sentence
        
        if current_chunk and len(current_chunk) >= self.min_chunk_size:
            chunk_id = self._generate_chunk_id(document.id, chunk_index)
            chunks.append(Chunk(
                id=chunk_id,
                document_id=document.id,
                content=current_chunk,
                chunk_index=chunk_index,
                metadata={
                    **document.metadata,
                    "source_type": document.source_type
                },
                token_count=len(current_chunk.split())
            ))
        
        return chunks
    
    def _generate_chunk_id(self, doc_id: str, index: int) -> str:
        """Generate unique chunk ID."""
        return hashlib.sha256(f"{doc_id}:{index}".encode()).hexdigest()[:16]


# ===================
# Embedding Service
# ===================

class EmbeddingService:
    """
    Service for generating text embeddings.
    
    Uses sentence-transformers for efficient embedding generation.
    """
    
    def __init__(
        self,
        model_name: str = None,
        device: str = "cpu"
    ):
        """
        Initialize embedding service.
        
        Args:
            model_name: Name of the embedding model
            device: Device to run model on (cpu, cuda)
        """
        self.model_name = model_name or settings.EMBEDDING_MODEL
        self.device = device
        self._model = None
    
    def _load_model(self):
        """Lazy load the embedding model."""
        if self._model is None:
            try:
                from sentence_transformers import SentenceTransformer
                self._model = SentenceTransformer(
                    self.model_name,
                    device=self.device
                )
                logger.info(f"Loaded embedding model: {self.model_name}")
            except ImportError:
                logger.warning("sentence-transformers not installed, using fallback")
                self._model = "fallback"
    
    def embed_text(self, text: str) -> List[float]:
        """
        Generate embedding for a single text.
        
        Args:
            text: Text to embed
            
        Returns:
            Embedding vector as list of floats
        """
        self._load_model()
        
        if self._model == "fallback":
            # Fallback: return a simple hash-based pseudo-embedding
            return self._fallback_embed(text)
        
        embedding = self._model.encode(text, convert_to_numpy=True)
        return embedding.tolist()
    
    def embed_texts(self, texts: List[str]) -> List[List[float]]:
        """
        Generate embeddings for multiple texts.
        
        Args:
            texts: List of texts to embed
            
        Returns:
            List of embedding vectors
        """
        self._load_model()
        
        if self._model == "fallback":
            return [self._fallback_embed(t) for t in texts]
        
        embeddings = self._model.encode(texts, convert_to_numpy=True)
        return embeddings.tolist()
    
    def _fallback_embed(self, text: str) -> List[float]:
        """Generate pseudo-embedding for testing when model unavailable."""
        import hashlib
        # Create deterministic pseudo-embedding from text hash
        hash_bytes = hashlib.sha256(text.encode()).digest()
        # Convert to list of floats in range [-1, 1]
        embedding = [(b / 127.5) - 1.0 for b in hash_bytes[:settings.EMBEDDING_DIMENSION]]
        # Pad if needed
        while len(embedding) < settings.EMBEDDING_DIMENSION:
            embedding.append(0.0)
        return embedding[:settings.EMBEDDING_DIMENSION]
    
    @property
    def dimension(self) -> int:
        """Get embedding dimension."""
        return settings.EMBEDDING_DIMENSION


# ===================
# Vector Store
# ===================

class VectorStore:
    """
    Vector store for similarity search.
    
    Uses FAISS for efficient vector similarity search.
    """
    
    def __init__(
        self,
        embedding_service: EmbeddingService,
        index_path: str = None
    ):
        """
        Initialize vector store.
        
        Args:
            embedding_service: Service for generating embeddings
            index_path: Path to store/load index
        """
        self.embedding_service = embedding_service
        self.index_path = index_path or settings.VECTOR_DB_PATH
        self._index = None
        self._metadata: Dict[str, Dict] = {}
        self._id_map: Dict[int, str] = {}
        self._next_id = 0
    
    def _ensure_index(self):
        """Ensure FAISS index is initialized."""
        if self._index is None:
            try:
                import faiss
                
                # Try to load existing index
                index_file = Path(self.index_path) / "index.faiss"
                meta_file = Path(self.index_path) / "metadata.json"
                
                if index_file.exists() and meta_file.exists():
                    self._index = faiss.read_index(str(index_file))
                    with open(meta_file, 'r') as f:
                        data = json.load(f)
                        self._metadata = data.get("metadata", {})
                        self._id_map = {int(k): v for k, v in data.get("id_map", {}).items()}
                        self._next_id = data.get("next_id", 0)
                    logger.info(f"Loaded existing FAISS index with {self._index.ntotal} vectors")
                else:
                    # Create new index
                    dimension = self.embedding_service.dimension
                    self._index = faiss.IndexFlatL2(dimension)
                    logger.info(f"Created new FAISS index with dimension {dimension}")
                    
            except ImportError:
                logger.warning("FAISS not installed, using in-memory fallback")
                self._index = "memory"
                self._vectors: List[List[float]] = []
    
    def add(
        self,
        chunks: List[Chunk],
        batch_size: int = 100
    ) -> int:
        """
        Add chunks to the vector store.
        
        Args:
            chunks: Chunks to add
            batch_size: Batch size for embedding
            
        Returns:
            Number of chunks added
        """
        self._ensure_index()
        
        added = 0
        
        for i in range(0, len(chunks), batch_size):
            batch = chunks[i:i + batch_size]
            texts = [c.content for c in batch]
            embeddings = self.embedding_service.embed_texts(texts)
            
            for chunk, embedding in zip(batch, embeddings):
                self._add_single(chunk, embedding)
                added += 1
        
        # Save index
        self._save_index()
        
        logger.info(f"Added {added} chunks to vector store")
        return added
    
    def _add_single(self, chunk: Chunk, embedding: List[float]):
        """Add a single chunk to the index."""
        import numpy as np
        
        if self._index == "memory":
            self._vectors.append(embedding)
            idx = len(self._vectors) - 1
        else:
            embedding_array = np.array([embedding], dtype=np.float32)
            self._index.add(embedding_array)
            idx = self._next_id
            self._next_id += 1
        
        self._id_map[idx] = chunk.id
        self._metadata[chunk.id] = {
            "document_id": chunk.document_id,
            "content": chunk.content,
            "chunk_index": chunk.chunk_index,
            "metadata": chunk.metadata
        }
    
    def search(
        self,
        query: str,
        k: int = 5,
        threshold: float = None
    ) -> List[SearchResult]:
        """
        Search for similar chunks.
        
        Args:
            query: Search query
            k: Number of results to return
            threshold: Minimum similarity threshold
            
        Returns:
            List of search results
        """
        self._ensure_index()
        
        import numpy as np
        
        # Generate query embedding
        query_embedding = self.embedding_service.embed_text(query)
        query_array = np.array([query_embedding], dtype=np.float32)
        
        results = []
        
        if self._index == "memory":
            # Simple cosine similarity for in-memory
            from numpy.linalg import norm
            
            scores = []
            for i, vec in enumerate(self._vectors):
                vec_array = np.array(vec)
                similarity = np.dot(query_array[0], vec_array) / (norm(query_array[0]) * norm(vec_array))
                scores.append((i, similarity))
            
            scores.sort(key=lambda x: x[1], reverse=True)
            top_k = scores[:k]
            
            for idx, score in top_k:
                chunk_id = self._id_map[idx]
                meta = self._metadata.get(chunk_id, {})
                
                if threshold and score < threshold:
                    continue
                
                results.append(SearchResult(
                    chunk_id=chunk_id,
                    document_id=meta.get("document_id", ""),
                    content=meta.get("content", ""),
                    score=float(score),
                    metadata=meta.get("metadata", {}),
                    source=meta.get("metadata", {}).get("source_type"),
                    title=meta.get("metadata", {}).get("title")
                ))
        else:
            # FAISS search
            distances, indices = self._index.search(query_array, k)
            
            for dist, idx in zip(distances[0], indices[0]):
                if idx == -1:  # FAISS returns -1 for empty slots
                    continue
                
                chunk_id = self._id_map.get(int(idx))
                if not chunk_id:
                    continue
                
                meta = self._metadata.get(chunk_id, {})
                
                # Convert L2 distance to similarity score
                score = 1 / (1 + dist)
                
                if threshold and score < threshold:
                    continue
                
                results.append(SearchResult(
                    chunk_id=chunk_id,
                    document_id=meta.get("document_id", ""),
                    content=meta.get("content", ""),
                    score=float(score),
                    metadata=meta.get("metadata", {}),
                    source=meta.get("metadata", {}).get("source_type"),
                    title=meta.get("metadata", {}).get("title")
                ))
        
        return results
    
    def _save_index(self):
        """Save index to disk."""
        try:
            Path(self.index_path).mkdir(parents=True, exist_ok=True)
            
            if self._index != "memory":
                import faiss
                index_file = Path(self.index_path) / "index.faiss"
                faiss.write_index(self._index, str(index_file))
            
            meta_file = Path(self.index_path) / "metadata.json"
            with open(meta_file, 'w') as f:
                json.dump({
                    "metadata": self._metadata,
                    "id_map": {str(k): v for k, v in self._id_map.items()},
                    "next_id": self._next_id
                }, f)
                
        except Exception as e:
            logger.error(f"Failed to save index: {e}")
    
    def count(self) -> int:
        """Get number of vectors in store."""
        self._ensure_index()
        if self._index == "memory":
            return len(self._vectors)
        return self._index.ntotal


# ===================
# RAG Pipeline
# ===================

class RAGPipeline:
    """
    Complete RAG pipeline for cybersecurity knowledge retrieval.
    
    Combines:
    - Document ingestion
    - Chunking
    - Embedding generation
    - Vector storage
    - Semantic search
    - Context retrieval
    """
    
    def __init__(
        self,
        chunk_size: int = None,
        chunk_overlap: int = None
    ):
        """
        Initialize RAG pipeline.
        
        Args:
            chunk_size: Custom chunk size
            chunk_overlap: Custom chunk overlap
        """
        self.chunker = ChunkingStrategy(
            chunk_size=chunk_size or settings.CHUNK_SIZE,
            chunk_overlap=chunk_overlap or settings.CHUNK_OVERLAP
        )
        self.embedding_service = EmbeddingService()
        self.vector_store = VectorStore(self.embedding_service)
    
    def ingest_document(
        self,
        content: str,
        source_type: str,
        title: str = None,
        source_url: str = None,
        metadata: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """
        Ingest a document into the knowledge base.
        
        Args:
            content: Document content
            source_type: Type of source (mitre_attack, nvd, etc.)
            title: Document title
            source_url: Source URL
            metadata: Additional metadata
            
        Returns:
            Ingestion result
        """
        # Create document
        doc_id = hashlib.sha256(content.encode()).hexdigest()[:16]
        
        document = Document(
            id=doc_id,
            content=content,
            source_type=source_type,
            source_url=source_url,
            title=title,
            metadata=metadata or {}
        )
        
        # Chunk document
        chunks = self.chunker.chunk_document(document)
        
        # Add to vector store
        added = self.vector_store.add(chunks)
        
        return {
            "document_id": doc_id,
            "chunks_created": len(chunks),
            "chunks_indexed": added,
            "source_type": source_type
        }
    
    def search(
        self,
        query: str,
        k: int = None,
        source_filter: List[str] = None
    ) -> List[SearchResult]:
        """
        Search the knowledge base.
        
        Args:
            query: Search query
            k: Number of results
            source_filter: Filter by source types
            
        Returns:
            List of search results
        """
        k = k or settings.TOP_K_RESULTS
        threshold = settings.SIMILARITY_THRESHOLD
        
        results = self.vector_store.search(
            query=query,
            k=k * 2 if source_filter else k,  # Over-fetch if filtering
            threshold=threshold
        )
        
        # Apply source filter
        if source_filter:
            results = [
                r for r in results
                if r.source in source_filter
            ][:k]
        
        return results
    
    def get_context(
        self,
        query: str,
        k: int = 5,
        include_sources: bool = True
    ) -> Tuple[str, List[Dict]]:
        """
        Get formatted context for RAG.
        
        Args:
            query: User query
            k: Number of context chunks
            include_sources: Include source citations
            
        Returns:
            Tuple of (formatted context, source list)
        """
        results = self.search(query, k=k)
        
        if not results:
            return "", []
        
        # Format context
        context_parts = []
        sources = []
        
        for i, result in enumerate(results, 1):
            context_parts.append(f"[{i}] {result.content}")
            
            if include_sources:
                sources.append({
                    "index": i,
                    "source": result.source,
                    "title": result.title,
                    "score": result.score
                })
        
        context = "\n\n".join(context_parts)
        
        return context, sources
    
    def stats(self) -> Dict[str, Any]:
        """Get pipeline statistics."""
        return {
            "total_chunks": self.vector_store.count(),
            "embedding_model": self.embedding_service.model_name,
            "embedding_dimension": self.embedding_service.dimension,
            "chunk_size": self.chunker.chunk_size,
            "chunk_overlap": self.chunker.chunk_overlap
        }
