"""Connect to Qdrant for indexing and retrieval."""

from qdrant_client import QdrantClient

from config.settings import Settings


def connect_qdrant(settings: Settings) -> QdrantClient:
    if not settings.qdrant_url:
        raise ValueError("Set QDRANT_URL to your Qdrant server")
    cloud_inference = settings.embedding_provider == "qdrant_cloud"
    return QdrantClient(
        url=settings.qdrant_url,
        api_key=settings.qdrant_api_key or None,
        cloud_inference=cloud_inference,
        timeout=60 if cloud_inference else None,
    )
