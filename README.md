# AI-Powered Cybersecurity Threat Intelligence System

## 🛡️ Overview

An enterprise-grade, production-ready cybersecurity threat intelligence platform powered by Multi-Agent AI, RAG (Retrieval-Augmented Generation), and real-time threat analysis. Built for SOC analysts, security researchers, and cybersecurity teams.

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                              FRONTEND (React + Tailwind)                         │
│  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐       │
│  │Dashboard│ │Threat   │ │IOC      │ │CVE      │ │AI Chat  │ │Reports  │       │
│  │         │ │Feed     │ │Analysis │ │Viewer   │ │Assistant│ │Viewer   │       │
│  └────┬────┘ └────┬────┘ └────┬────┘ └────┬────┘ └────┬────┘ └────┬────┘       │
└───────┼──────────┼──────────┼──────────┼──────────┼──────────┼─────────────────┘
        │          │          │          │          │          │
        └──────────┴──────────┴──────────┴──────────┴──────────┘
                                    │
                          ┌─────────▼─────────┐
                          │   API Gateway     │
                          │   (FastAPI)       │
                          │   + WebSockets    │
                          └─────────┬─────────┘
                                    │
        ┌───────────────────────────┼───────────────────────────┐
        │                           │                           │
┌───────▼───────┐         ┌─────────▼─────────┐       ┌─────────▼─────────┐
│ Authentication│         │  Multi-Agent      │       │    RAG Pipeline   │
│    Service    │         │  Orchestrator     │       │                   │
│   (JWT/RBAC)  │         │    (CrewAI)       │       │  (LangChain +     │
└───────────────┘         └─────────┬─────────┘       │   Vector DB)      │
                                    │                 └─────────┬─────────┘
        ┌───────────────────────────┼───────────────────────────┤
        │           │               │               │           │
┌───────▼───┐ ┌─────▼─────┐ ┌───────▼───────┐ ┌─────▼─────┐ ┌───▼───────┐
│  Threat   │ │Vulnerability│ │     IOC     │ │ Incident  │ │  Report   │
│Intel Agent│ │   Agent    │ │ Correlation │ │ Response  │ │ Generator │
│           │ │            │ │   Agent     │ │   Agent   │ │   Agent   │
└─────┬─────┘ └─────┬─────┘ └──────┬──────┘ └─────┬─────┘ └─────┬─────┘
      │             │              │              │             │
      └─────────────┴──────────────┼──────────────┴─────────────┘
                                   │
                    ┌──────────────┼──────────────┐
                    │              │              │
             ┌──────▼──────┐ ┌─────▼─────┐ ┌──────▼──────┐
             │  PostgreSQL │ │   Redis   │ │ Vector DB  │
             │  (Primary)  │ │  (Cache)  │ │  (FAISS)   │
             └─────────────┘ └───────────┘ └────────────┘
                    │
             ┌──────▼──────┐
             │   Celery    │
             │   Workers   │
             └─────────────┘
```

## 🚀 Tech Stack

### Backend
- **FastAPI** - High-performance async API framework
- **CrewAI** - Multi-agent orchestration
- **LangChain** - LLM orchestration and RAG
- **Groq API + Llama 3 70B** - LLM inference
- **PostgreSQL** - Primary database
- **Redis** - Caching, pub/sub, session management
- **Celery** - Distributed task queue
- **FAISS/Qdrant** - Vector database for embeddings
- **SQLAlchemy** - ORM with async support

### Frontend
- **React 18** - UI framework
- **Tailwind CSS** - Styling
- **ShadCN UI** - Component library
- **React Query** - Server state management
- **Socket.IO** - Real-time updates
- **Recharts** - Data visualization
- **Axios** - HTTP client

### Infrastructure
- **Docker + Docker Compose** - Containerization
- **Nginx** - Reverse proxy
- **Prometheus + Grafana** - Monitoring
- **OpenTelemetry** - Observability
- **GitHub Actions** - CI/CD

## 📁 Project Structure

```
cyber-threat-intel/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── v1/
│   │   │   │   ├── endpoints/
│   │   │   │   │   ├── auth.py
│   │   │   │   │   ├── threats.py
│   │   │   │   │   ├── cve.py
│   │   │   │   │   ├── ioc.py
│   │   │   │   │   ├── reports.py
│   │   │   │   │   ├── chat.py
│   │   │   │   │   ├── dashboard.py
│   │   │   │   │   └── websocket.py
│   │   │   │   └── router.py
│   │   │   └── deps.py
│   │   ├── agents/
│   │   │   ├── crew/
│   │   │   │   ├── threat_intel_crew.py
│   │   │   │   └── incident_response_crew.py
│   │   │   ├── threat_intel_agent.py
│   │   │   ├── vulnerability_agent.py
│   │   │   ├── ioc_correlation_agent.py
│   │   │   ├── incident_response_agent.py
│   │   │   ├── report_generator_agent.py
│   │   │   └── rag_knowledge_agent.py
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   ├── security.py
│   │   │   ├── logging.py
│   │   │   └── exceptions.py
│   │   ├── db/
│   │   │   ├── base.py
│   │   │   ├── session.py
│   │   │   └── init_db.py
│   │   ├── models/
│   │   │   ├── user.py
│   │   │   ├── threat.py
│   │   │   ├── incident.py
│   │   │   ├── ioc.py
│   │   │   ├── cve.py
│   │   │   ├── report.py
│   │   │   └── audit.py
│   │   ├── rag/
│   │   │   ├── pipeline.py
│   │   │   ├── embeddings.py
│   │   │   ├── retriever.py
│   │   │   ├── chunking.py
│   │   │   └── ingestion.py
│   │   ├── schemas/
│   │   │   ├── user.py
│   │   │   ├── threat.py
│   │   │   ├── ioc.py
│   │   │   └── report.py
│   │   ├── services/
│   │   │   ├── auth_service.py
│   │   │   ├── threat_service.py
│   │   │   ├── cve_service.py
│   │   │   ├── report_service.py
│   │   │   └── websocket_service.py
│   │   ├── tasks/
│   │   │   ├── celery_app.py
│   │   │   ├── threat_tasks.py
│   │   │   └── report_tasks.py
│   │   ├── prompts/
│   │   │   ├── system_prompts.py
│   │   │   ├── agent_prompts.py
│   │   │   └── analysis_prompts.py
│   │   └── main.py
│   ├── tests/
│   ├── alembic/
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── hooks/
│   │   ├── services/
│   │   ├── store/
│   │   └── utils/
│   ├── package.json
│   └── Dockerfile
├── infra/
│   ├── docker/
│   ├── k8s/
│   └── nginx/
├── monitoring/
│   ├── prometheus/
│   └── grafana/
├── docker-compose.yml
└── .github/
    └── workflows/
```

## 🎯 Key Features

### Multi-Agent AI System
- **Threat Intelligence Agent** - Real-time threat collection and analysis
- **Vulnerability Agent** - CVE analysis and MITRE ATT&CK mapping
- **IOC Correlation Agent** - Graph-based indicator correlation
- **Incident Response Agent** - Automated remediation recommendations
- **Report Generator Agent** - Executive and technical report generation
- **RAG Knowledge Agent** - Contextual cybersecurity knowledge retrieval

### RAG Pipeline
- MITRE ATT&CK framework integration
- NVD CVE database ingestion
- CISA advisory processing
- Threat blog aggregation
- Semantic search with reranking
- Source citations and hallucination reduction

### Real-Time Capabilities
- WebSocket-based live threat feeds
- Real-time alert streaming
- Agent activity monitoring
- Dashboard auto-refresh
- Incident timeline updates

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com/vishnudixit-everis/cyber-threat-intel.git
cd cyber-threat-intel

# Copy environment files
cp .env.example .env

# Start with Docker Compose
docker-compose up -d

# Access the application
# Frontend: http://localhost:3000
# Backend API: http://localhost:8000
# API Docs: http://localhost:8000/docs
```

## 📊 MVP Implementation Phases

### Phase 1: Foundation (Week 1-2)
- Backend core setup
- Database models
- Authentication service
- Basic API endpoints

### Phase 2: AI Agents (Week 3-4)
- CrewAI integration
- Agent implementation
- RAG pipeline setup
- Vector database configuration

### Phase 3: Frontend (Week 5-6)
- React application setup
- Dashboard components
- Real-time integration
- Authentication UI

### Phase 4: Production (Week 7-8)
- Docker deployment
- Monitoring setup
- Security hardening
- Performance optimization

## 🔐 Security Considerations

- JWT-based authentication with refresh tokens
- Role-based access control (RBAC)
- Rate limiting and throttling
- Input validation and sanitization
- Prompt injection protection
- RAG poisoning defense
- Encrypted secrets management
- Comprehensive audit logging
- OWASP compliance

## 📈 Scaling Strategy

- Horizontal scaling with Kubernetes
- Redis clustering for caching
- PostgreSQL read replicas
- Celery worker auto-scaling
- CDN for static assets
- Connection pooling optimization

## 📄 License

MIT License - See LICENSE file for details.
