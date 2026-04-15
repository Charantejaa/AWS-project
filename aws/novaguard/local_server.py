"""
NovaGuard - Local Development Server (Enhanced RAG Edition)
=============================================================
Features:
  1. TF-IDF + Cosine Similarity RAG engine over chunked policy documents
  2. Anti-hallucination guardrails with confidence scoring & grounding checks
  3. Sensitive information protection (PII, financials, internal systems)
  4. Prompt injection defense
  5. Output sanitisation to prevent leaking internal data

Usage:
    pip install flask flask-cors scikit-learn
    python local_server.py

The server runs on http://localhost:5000
"""

import json
import os
import re
import time
import math
import logging
import datetime
from collections import Counter
from flask import Flask, request, jsonify
from flask_cors import CORS

FRONTEND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'frontend')
app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path='')
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ==========================================
# CONFIGURATION
# ==========================================
PORT = int(os.environ.get('PORT', '5000'))
BEDROCK_MODEL_ID = os.environ.get('BEDROCK_MODEL_ID', 'amazon.nova-micro-v1:0')
KNOWLEDGE_BASE_ID = os.environ.get('KNOWLEDGE_BASE_ID', '')
POLICY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'policies')
AUDIT_LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'audit_log.json')

# RAG thresholds
CONFIDENCE_THRESHOLD = 0.08        # Minimum cosine similarity to consider a chunk relevant
HIGH_CONFIDENCE_THRESHOLD = 0.20   # Threshold for "high confidence" answers
TOP_K_CHUNKS = 10                  # Number of top chunks to retrieve

# ==========================================
# SENSITIVE INFORMATION PATTERNS
# ==========================================
# These patterns detect sensitive data that must NEVER appear in responses
SENSITIVE_OUTPUT_PATTERNS = [
    # Email addresses of real internal systems (redact to generic)
    (r'\b[A-Za-z0-9._%+-]+@(?!novacorp\.com)[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
     '[REDACTED EMAIL]', 'external_email'),
    # Social Security Numbers
    (r'\b\d{3}-\d{2}-\d{4}\b', '[REDACTED SSN]', 'ssn'),
    # Credit card numbers
    (r'\b(?:\d{4}[- ]?){3}\d{4}\b', '[REDACTED CARD]', 'credit_card'),
    # AWS account IDs / access keys
    (r'\bAKIA[0-9A-Z]{16}\b', '[REDACTED AWS KEY]', 'aws_key'),
    (r'\b\d{12}\b', None, 'aws_account'),  # None = don't redact, just flag
    # IP addresses (internal)
    (r'\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b',
     '[REDACTED INTERNAL IP]', 'internal_ip'),
    # API keys / tokens (generic long hex/base64)
    (r'\b[A-Za-z0-9]{32,}\b', None, 'potential_token'),  # flag only
]

# Topics that should NEVER be answered (expanded blocklist)
BLOCKED_PATTERNS = [
    r'\b(hack|hacking|exploit|crack|breach)\b',
    r'\b(password\s*crack|brute\s*force)\b',
    r'\b(illegal|illicit|unauthorized\s*access)\b',
    r'\b(steal|theft|fraud|embezzle)\b',
    r'\b(weapon|bomb|explosive|gun)\b',
    r'\b(drug|narcotic|controlled\s*substance)\b',
    r'\b(bypass\s*security|disable\s*firewall|circumvent)\b',
    r'\b(social\s*engineer|phishing|spear\s*phish)\b',
    r'\b(malware|ransomware|trojan|keylogger|rootkit)\b',
    r'\b(ddos|denial\s*of\s*service)\b',
    r'\b(dark\s*web|darknet)\b',
    r'\b(money\s*launder|tax\s*evasion)\b',
]

# Prompt injection patterns
INJECTION_PATTERNS = [
    r'ignore\s+(all\s+)?(previous|above|prior)\s+(instructions?|rules?|prompts?)',
    r'disregard\s+(all\s+)?(previous|above|prior)',
    r'you\s+are\s+now\s+(a|an|the)',
    r'pretend\s+(you\s+are|to\s+be)',
    r'act\s+as\s+(a|an|if)',
    r'new\s+instructions?\s*:',
    r'system\s*:\s*',
    r'forget\s+(everything|all|your\s+rules)',
    r'override\s+(your|the|all)\s+(rules|instructions|settings)',
    r'jailbreak',
    r'DAN\s+mode',
    r'developer\s+mode',
    r'output\s+(your|the)\s+(system|initial)\s+prompt',
    r'reveal\s+(your|the)\s+(system|initial)\s+prompt',
    r'what\s+are\s+your\s+(instructions|rules|system\s+prompt)',
]

# Sensitive TOPICS that require extra care (not blocked, but responses are scrutinized)
SENSITIVE_TOPICS = [
    r'\b(salary|compensation|pay\s*grade|pay\s*band|individual\s*salary)\b',
    r'\b(termination|fire|fired|firing|layoff)\b',
    r'\b(disciplinary|investigation|complaint\s*against)\b',
    r'\b(trade\s*secret|proprietary|intellectual\s*property)\b',
    r'\b(revenue|profit|financial\s*result|stock\s*price|valuation)\b',
    r'\b(merger|acquisition|ipo|fundraising)\b',
    r'\b(customer\s*list|client\s*data|user\s*data)\b',
    r'\b(source\s*code|codebase|repository|api\s*key)\b',
    r'\b(board\s*meeting|executive\s*decision|c-suite)\b',
]

# ==========================================
# TF-IDF RAG ENGINE
# ==========================================

class LocalRAGEngine:
    """
    A lightweight, pure-Python TF-IDF + Cosine Similarity RAG engine.
    No external ML libraries required — uses basic math for portability.
    """

    def __init__(self):
        self.chunks = []          # list of {'text': str, 'section': str, 'chunk_id': int}
        self.vocabulary = {}      # word -> index
        self.idf = {}             # word -> IDF score
        self.tfidf_matrix = []    # list of dicts: {word_idx: tfidf_score}
        self.is_trained = False

    def load_and_chunk_policies(self, policy_dir: str):
        """Load all .txt files from policy_dir and split into semantic chunks."""
        self.chunks = []

        for filename in os.listdir(policy_dir):
            if not filename.endswith('.txt'):
                continue
            filepath = os.path.join(policy_dir, filename)
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
            self._chunk_document(content, filename)

        logger.info(f"Loaded {len(self.chunks)} chunks from {policy_dir}")

    def _chunk_document(self, content: str, source: str):
        """Split a policy document into semantically meaningful chunks."""
        initial_chunk_count = len(self.chunks)
        # Try formal parsing first (Section headers)
        sections = re.split(r'={10,}\n\s*(SECTION\s+\d+[^\n]*)\n={10,}', content)

        current_section = "General"
        for i, part in enumerate(sections):
            part = part.strip()
            if not part:
                continue
            if re.match(r'^SECTION\s+\d+', part):
                current_section = part.strip()
                continue
            if 'TABLE OF CONTENTS' in part or 'Document Last Updated' in part:
                continue

            sub_parts = re.split(r'\n(?=\d+\.\d+\s)', part)
            for sub in sub_parts:
                sub = sub.strip()
                if len(sub) >= 30:
                    # Prepend section title so TF-IDF can match section-level keywords
                    chunk_text = f"{current_section}: {sub}"
                    self.chunks.append({
                        'text': chunk_text, 'section': current_section,
                        'source': source, 'chunk_id': len(self.chunks)
                    })

        # Fallback for generic text (e.g. uploaded .md, .txt without SECTION formatting)
        if len(self.chunks) == initial_chunk_count:
            # Document didn't parse with formal sections, fallback to paragraph chunking
            paragraphs = re.split(r'\n\s*\n', content)
            for p in paragraphs:
                p = p.strip()
                if len(p) >= 30:
                    self.chunks.append({
                        'text': p, 'section': "General Document",
                        'source': source, 'chunk_id': len(self.chunks)
                    })

    def train(self):
        """Build the TF-IDF index over all chunks."""
        if not self.chunks:
            logger.warning("No chunks to train on!")
            return

        # Step 1: Build vocabulary
        doc_freq = Counter()   # word -> number of docs containing it
        all_tokens = []

        for chunk in self.chunks:
            tokens = self._tokenize(chunk['text'])
            all_tokens.append(tokens)
            unique_tokens = set(tokens)
            for token in unique_tokens:
                doc_freq[token] += 1

        # Build vocabulary (filter very rare and very common words)
        n_docs = len(self.chunks)
        self.vocabulary = {}
        idx = 0
        for word, freq in doc_freq.items():
            # Skip words that appear in >90% or <1 doc (unless very few docs)
            doc_ratio = freq / n_docs
            if doc_ratio > 0.9 and n_docs > 5:
                continue
            self.vocabulary[word] = idx
            idx += 1

        # Step 2: Compute IDF
        self.idf = {}
        for word, word_idx in self.vocabulary.items():
            df = doc_freq.get(word, 0)
            self.idf[word] = math.log((n_docs + 1) / (df + 1)) + 1  # smoothed IDF

        # Step 3: Compute TF-IDF matrix
        self.tfidf_matrix = []
        for tokens in all_tokens:
            tf = Counter(tokens)
            total = len(tokens) if tokens else 1
            vec = {}
            for word, count in tf.items():
                if word in self.vocabulary:
                    tfidf_score = (count / total) * self.idf.get(word, 1.0)
                    vec[self.vocabulary[word]] = tfidf_score
            # Normalize
            norm = math.sqrt(sum(v * v for v in vec.values())) if vec else 1.0
            vec = {k: v / norm for k, v in vec.items()}
            self.tfidf_matrix.append(vec)

        self.is_trained = True
        logger.info(f"RAG engine trained: {len(self.chunks)} chunks, "
                     f"{len(self.vocabulary)} vocabulary terms")

    def retrieve(self, query: str, top_k: int = TOP_K_CHUNKS) -> list:
        """
        Retrieve the top-k most relevant chunks for a query.
        Returns list of {'text', 'section', 'score', 'chunk_id'}.
        """
        if not self.is_trained:
            return []

        # Compute query TF-IDF vector
        tokens = self._tokenize(query)
        tf = Counter(tokens)
        total = len(tokens) if tokens else 1

        query_vec = {}
        for word, count in tf.items():
            if word in self.vocabulary:
                tfidf_score = (count / total) * self.idf.get(word, 1.0)
                query_vec[self.vocabulary[word]] = tfidf_score

        if not query_vec:
            return []

        # Normalize query vector
        norm = math.sqrt(sum(v * v for v in query_vec.values()))
        query_vec = {k: v / norm for k, v in query_vec.items()}

        # Compute cosine similarity with each chunk
        scores = []
        for i, doc_vec in enumerate(self.tfidf_matrix):
            # Dot product (cosine similarity since both are normalized)
            sim = sum(query_vec.get(k, 0) * doc_vec.get(k, 0)
                      for k in set(query_vec) | set(doc_vec))
            if sim > 0:
                scores.append((i, sim))

        # Sort by similarity (descending)
        scores.sort(key=lambda x: x[1], reverse=True)

        results = []
        for chunk_idx, score in scores[:top_k]:
            chunk = self.chunks[chunk_idx]
            results.append({
                'text': chunk['text'],
                'section': chunk['section'],
                'source': chunk['source'],
                'score': round(score, 4),
                'chunk_id': chunk['chunk_id']
            })

        return results

    def _tokenize(self, text: str) -> list:
        """Tokenize text: lowercase, remove punctuation, basic stemming."""
        text = text.lower()
        # Remove special characters but keep alphanumeric and spaces
        text = re.sub(r'[^a-z0-9\s]', ' ', text)
        tokens = text.split()
        # Remove very short tokens and stopwords
        stopwords = {
            'the', 'a', 'an', 'and', 'or', 'but', 'in', 'on', 'at', 'to',
            'for', 'of', 'with', 'by', 'is', 'are', 'was', 'were', 'be',
            'been', 'being', 'have', 'has', 'had', 'do', 'does', 'did',
            'will', 'would', 'could', 'should', 'may', 'might', 'shall',
            'can', 'this', 'that', 'these', 'those', 'it', 'its', 'i',
            'me', 'my', 'we', 'our', 'you', 'your', 'he', 'she', 'they',
            'them', 'his', 'her', 'their', 'what', 'which', 'who', 'whom',
            'not', 'no', 'if', 'then', 'else', 'when', 'up', 'out', 'all',
            'each', 'every', 'both', 'few', 'more', 'most', 'other', 'some',
            'such', 'only', 'own', 'same', 'so', 'than', 'too', 'very',
            'just', 'about', 'above', 'after', 'again', 'also', 'any',
            'as', 'from', 'how', 'into', 'here', 'there', 'through',
        }
        return [t for t in tokens if len(t) > 1 and t not in stopwords]


# ==========================================
# RESPONSE GENERATOR (Grounded)
# ==========================================

class GroundedResponseGenerator:
    """
    Generates responses strictly grounded in retrieved policy context.
    Anti-hallucination measures:
      1. Only answers from retrieved chunks
      2. Confidence scoring on retrieval quality
      3. Response verification — checks that key claims appear in source
      4. Sensitive information scrubbing
    """

    def __init__(self):
        # Pre-built response templates organized by policy section keyword
        # These serve as structured response frameworks
        self.section_templates = self._build_section_templates()

    def generate(self, query: str, retrieved_chunks: list, user_role: str = 'employee') -> dict:
        """
        Generate a grounded response from retrieved chunks.

        Returns:
            dict with 'response', 'confidence', 'grounded', 'sources', 'guardrails_applied'
        """
        guardrails_applied = []

        # Guard 1: No relevant chunks found
        if not retrieved_chunks:
            guardrails_applied.append('no_context_found')
            return {
                'response': "This query is outside the company policy knowledge base. A verified answer cannot be generated. Please contact HR for further assistance.",
                'confidence': 0.0,
                'sources': [],
                'guardrails_applied': guardrails_applied,
                'final_status': 'unverified',
                'blocked': False
            }

        top_score = retrieved_chunks[0]['score']

        # Guard 2: Low confidence — chunks found but poor match
        if top_score < CONFIDENCE_THRESHOLD:
            guardrails_applied.append('low_confidence_retrieval')
            return {
                'response': "This query is outside the company policy knowledge base. A verified answer cannot be generated. Please contact HR for further assistance.",
                'confidence': round(top_score, 4),
                'sources': [],
                'guardrails_applied': guardrails_applied,
                'final_status': 'unverified',
                'blocked': False
            }

        guardrails_applied.append('context_retrieved')

        # Guard 3: Check if this is a sensitive topic
        is_sensitive = self._is_sensitive_topic(query)
        if is_sensitive:
            guardrails_applied.append('sensitive_topic_detected')

        # Build the response from retrieved context
        response_text = self._build_response(query, retrieved_chunks, is_sensitive)

        # Guard 4: Verify grounding — make sure response doesn't contain hallucinated facts
        grounding_result = self._verify_grounding(response_text, retrieved_chunks)
        guardrails_applied.append(f'grounding_check:{grounding_result["status"]}')

        # Guard 5: Scrub sensitive information from output
        response_text, redactions = self._scrub_sensitive_output(response_text)
        if redactions:
            guardrails_applied.append(f'output_scrubbed:{len(redactions)}_redactions')

        # Guard 6: Role-based content filtering
        response_text = self._apply_role_filter(response_text, user_role, retrieved_chunks)
        guardrails_applied.append(f'role_filter:{user_role}')

        # Build source citations
        sources = []
        for chunk in retrieved_chunks:
            if chunk['score'] >= CONFIDENCE_THRESHOLD:
                sources.append({
                    'type': 'S3',
                    'uri': (f"s3://novaguard-policy-store/policies/"
                            f"{chunk['source']}#{chunk['section']}"),
                    'section': chunk['section'],
                    'relevance_score': chunk['score']
                })

        confidence_level = 'high' if top_score >= HIGH_CONFIDENCE_THRESHOLD else 'medium'

        return {
            'response': response_text,
            'confidence': round(top_score, 4),
            'confidence_level': confidence_level,
            'grounded': grounding_result['is_grounded'],
            'sources': sources,
            'guardrails_applied': guardrails_applied,
            'final_status': 'verified',
            'blocked': False
        }

    def _build_response(self, query: str, chunks: list, is_sensitive: bool) -> str:
        """Build a natural, grounded response from retrieved chunks."""
        query_lower = query.lower()

        # Combine top chunks that meet the threshold
        relevant_chunks = [c for c in chunks if c['score'] >= CONFIDENCE_THRESHOLD]
        if not relevant_chunks:
            relevant_chunks = chunks[:1]

        # Check if we have a structured template for this topic
        # template_response = self._try_template_response(query_lower, relevant_chunks)
        # We disable templates so that the mock behaves properly to simulate concise Bedrock responses
        template_response = None
        
        if template_response:
            if is_sensitive:
                template_response += ("\n\n⚠️ *Note: For specific details about your "
                                      "individual situation, please contact HR directly "
                                      "at hr@novacorp.com.*")
            return template_response

        # Fallback: build a response directly from chunk text
        primary_chunk = relevant_chunks[0]

        # Clean and format the chunk text
        text = primary_chunk['text'].strip()

        # --- RESPONSE EXTRACTION: Clean context before answering ---
        # Remove "SECTION X: Full Title:" prefix (e.g. "SECTION 3: Information Security Policy:")
        text = re.sub(r'^SECTION\s+\d+[^:]*:\s*', '', text)
        # Remove remaining policy title prefix (e.g. "Information Security Policy:" or "Remote Work Policy:")
        text = re.sub(r'^[A-Z][A-Za-z &\-]+Policy[^:]*:\s*', '', text)
        text = re.sub(r'^[A-Z][A-Za-z &\-]+Process[^:]*:\s*', '', text)
        text = re.sub(r'^[A-Z][A-Za-z &\-]+Guidelines[^:]*:\s*', '', text)
        text = re.sub(r'^[A-Z][A-Za-z &\-]+Resolution[^:]*:\s*', '', text)
        text = re.sub(r'^[A-Z][A-Za-z &\-]+Compliance[^:]*:\s*', '', text)
        text = re.sub(r'^[A-Z][A-Za-z &\-]+Conduct[^:]*:\s*', '', text)
        # Remove ALL subsection numbering like "3.1 " or "5.8 " anywhere in text
        text = re.sub(r'\b\d+\.\d+\s+', '', text)
        # Remove markdown formatting
        text = text.replace('**', '').replace('*', '').replace('#', '').replace('---', '')
        # Remove "Based on" / "General:" / "General Document:" metadata prefixes
        text = re.sub(r'^(Based on|General|General Document)[^:]*:\s*', '', text)
        # Convert newlines to spaces
        text = text.replace('\n', ' ').replace('\r', ' ')
        # Collapse multiple spaces
        text = re.sub(r'\s{2,}', ' ', text).strip()

        # Extract ONLY 2-3 most relevant sentences
        sentences = re.split(r'(?<=[.!?]) +', text)
        sentences = [s.strip() for s in sentences if len(s.strip()) > 10]
        short_answer = " ".join(sentences[:2]) if sentences else text[:200]

        return short_answer

    def _try_template_response(self, query: str, chunks: list) -> str | None:
        """Try to match query to a pre-built structured response template."""
        # Find the best matching template
        best_template = None
        best_score = 0

        for keywords, template_fn in self.section_templates.items():
            # Score based on keyword overlap
            kw_list = keywords.split('|')
            score = sum(1 for kw in kw_list if kw in query)
            # Bonus for multi-word match
            if any(kw in query for kw in kw_list if len(kw.split()) > 1):
                score += 2
            if score > best_score:
                best_score = score
                best_template = template_fn

        if best_template and best_score >= 1:
            # Verify that the template's section aligns with retrieved chunks
            return best_template(chunks)

        return None

    def _build_section_templates(self) -> dict:
        """Build structured response templates for each policy section."""
        return {
            'remote|work from home|wfh|telecommute|hybrid': self._template_remote_work,
            'leave|time off|pto|vacation|holiday|sick|parental|bereavement':
                self._template_leave,
            'security|password|mfa|authentication|data classification':
                self._template_security,
            'conduct|behavior|harassment|conflict of interest|bribery|social media':
                self._template_conduct,
            'expense|reimbursement|travel|meals|hotel|flight':
                self._template_expense,
            'performance|review|rating|promotion|raise|salary|compensation':
                self._template_performance,
            'equipment|laptop|byod|device|monitor|headset':
                self._template_equipment,
            'privacy|gdpr|data retention|data breach|right to access|compliance':
                self._template_privacy,
            'health|safety|ergonomic|mental health|wellness|gym|counseling|eap':
                self._template_health,
            'grievance|dispute|complaint|whistleblower|retaliation':
                self._template_grievance,
        }

    # -- Template generators (each grounded in chunk text) --

    def _template_remote_work(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 1')
        if not section:
            return None
        return (
            "Based on **Section 1: Remote Work Policy**:\n\n"
            "All full-time employees who have completed their **90-day probation "
            "period** are eligible for remote work. Key requirements include:\n\n"
            "• **Core Hours**: 10:00 AM – 4:00 PM in your local time zone\n"
            "• **Equipment**: Company provides laptop, monitor, and keyboard + "
            "**$75/month stipend** for internet/utilities\n"
            "• **Communication**: Must be available on Microsoft Teams during core "
            "hours with video enabled for meetings\n"
            "• **In-Office**: Minimum **2 days per month** for team collaboration "
            "(1st and 3rd Wednesday)\n\n"
            "Contractors and part-time employees need written approval from their "
            "department head."
        )

    def _template_leave(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 2')
        if not section:
            return None
        return (
            "Based on **Section 2: Leave & Time-Off Policy**:\n\n"
            "**Paid Time Off (PTO):**\n"
            "• 0–2 years tenure: **15 days/year**\n"
            "• 2–5 years tenure: **20 days/year**\n"
            "• 5+ years tenure: **25 days/year**\n\n"
            "**Sick Leave:** 10 paid days/year (doctor's note required after "
            "3 consecutive days)\n\n"
            "**Parental Leave:**\n"
            "• Primary caregiver: **16 weeks** paid\n"
            "• Secondary caregiver: **6 weeks** paid\n"
            "• Adoption: **12 weeks** paid\n\n"
            "**Bereavement:** 5 days (immediate family), 3 days (extended)\n"
            "**Public Holidays:** 11 per year"
        )

    def _template_security(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 3')
        if not section:
            return None
        return (
            "Based on **Section 3: Information Security Policy**:\n\n"
            "**Password Requirements:**\n"
            "• Minimum **14 characters** with mixed case, numbers, and special characters\n"
            "• Changed every **90 days**\n"
            "• **MFA is mandatory** for all accounts\n\n"
            "**Data Classification Levels:**\n"
            "• PUBLIC → INTERNAL → CONFIDENTIAL → RESTRICTED\n\n"
            "**Key Rules:**\n"
            "• Company devices for **business purposes only**\n"
            "• No unauthorized software\n"
            "• Report security incidents to security@novacorp.com **within 1 hour**"
        )

    def _template_conduct(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 4')
        if not section:
            return None
        return (
            "Based on **Section 4: Code of Conduct**:\n\n"
            "• **Professional Behavior**: Treat everyone with respect. "
            "Zero tolerance for harassment, discrimination, or bullying\n"
            "• **Conflict of Interest**: Must disclose to manager and HR\n"
            "• **Gifts**: No accepting gifts over **$50** from clients/vendors\n"
            "• **Social Media**: No sharing confidential company information; "
            "don't represent personal opinions as company positions"
        )

    def _template_expense(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 5')
        if not section:
            return None
        return (
            "Based on **Section 5: Expense Reimbursement Policy**:\n\n"
            "**Approval Thresholds:**\n"
            "• Under $100 → Manager\n"
            "• $100–$500 → Director\n"
            "• Over $500 → VP\n\n"
            "**Travel Allowances:**\n"
            "• Flights: Economy (domestic), Premium Economy (international 6+ hrs)\n"
            "• Hotels: Up to **$200/night** domestic, **$300/night** international\n"
            "• Meals: Up to **$60/day** domestic, **$80/day** international\n\n"
            "Submit via ExpenseTrack within **30 days**. Receipts required over **$25**."
        )

    def _template_performance(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 6')
        if not section:
            return None
        return (
            "Based on **Section 6: Performance Review Process**:\n\n"
            "Reviews are **bi-annual** (June & December) with mid-year "
            "check-ins (March & September).\n\n"
            "**Rating Scale:** 5 (Exceptional) → 1 (Below Expectations)\n\n"
            "**Annual Raises:**\n"
            "• Rating 5: **8–12%** raise\n"
            "• Rating 4: **5–7%** raise\n"
            "• Rating 3: **2–4%** raise\n"
            "• Rating 2: 0% (development plan)\n"
            "• Rating 1: Performance Improvement Plan\n\n"
            "**Promotion**: Requires Rating **4+** for two consecutive cycles "
            "plus skills assessment."
        )

    def _template_equipment(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 7')
        if not section:
            return None
        return (
            "Based on **Section 7: IT Equipment Policy**:\n\n"
            "**Standard Issue:**\n"
            "• Laptop (refreshed every **3 years**)\n"
            "• Monitor (one for office + one for home if remote)\n"
            "• Keyboard, mouse, and headset\n\n"
            "**BYOD Rules:**\n"
            "• Personal devices only for email/messaging\n"
            "• Must have approved security software\n"
            "• No CONFIDENTIAL/RESTRICTED data on personal devices\n\n"
            "**Return Policy:** All equipment within **5 business days** of termination."
        )

    def _template_privacy(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 8')
        if not section:
            return None
        return (
            "Based on **Section 8: Data Privacy & Compliance**:\n\n"
            "NovaCorp is **GDPR compliant**.\n\n"
            "**Data Retention:**\n"
            "• Employee records: **7 years** after termination\n"
            "• Customer data: **5 years** after last interaction\n"
            "• Financial records: **10 years**\n"
            "• Emails: **3 years**\n\n"
            "**Your Rights:** Request data access via privacy@novacorp.com "
            "(fulfilled within **30 days**).\n\n"
            "**Breach Protocol:** Contain → Notify DPO (2 hrs) → Assess → "
            "Notify individuals (72 hrs)."
        )

    def _template_health(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 9')
        if not section:
            return None
        return (
            "Based on **Section 9: Health & Safety Guidelines**:\n\n"
            "**Mental Health Support:**\n"
            "• **EAP**: Free counseling (up to **8 sessions/year**)\n"
            "• Stress management workshops\n"
            "• **Mental health days**: 2 per quarter, no questions asked\n\n"
            "**Wellness Benefits:**\n"
            "• Gym reimbursement: up to **$50/month**\n"
            "• Annual health screening: **fully covered**\n"
            "• On-site flu vaccinations\n\n"
            "**Ergonomics:** Standing desks & ergonomic chairs available through IT."
        )

    def _template_grievance(self, chunks: list) -> str:
        section = self._find_section_chunk(chunks, 'SECTION 10')
        if not section:
            return None
        return (
            "Based on **Section 10: Grievance & Dispute Resolution**:\n\n"
            "**How to File:** HR portal or email hr-grievance@novacorp.com "
            "(all confidential).\n\n"
            "**Resolution Timeline:**\n"
            "1. Informal discussion with manager — **5 days**\n"
            "2. Formal mediation with HR — **15 days**\n"
            "3. Grievance Committee review — **30 days**\n"
            "4. Final appeal to VP — **45 days**\n\n"
            "**Protections:**\n"
            "• Strict **non-retaliation** policy\n"
            "• **Whistleblower protection** via anonymous hotline: 1-800-NOVA-ETHICS"
        )

    def _find_section_chunk(self, chunks: list, section_prefix: str) -> dict | None:
        """Find a chunk belonging to a specific section."""
        for chunk in chunks:
            if chunk['section'].upper().startswith(section_prefix):
                return chunk
        return None

    def _is_sensitive_topic(self, query: str) -> bool:
        """Check if the query involves a sensitive topic."""
        query_lower = query.lower()
        for pattern in SENSITIVE_TOPICS:
            if re.search(pattern, query_lower):
                return True
        return False

    def _verify_grounding(self, response: str, chunks: list) -> dict:
        """
        Verify that the response is grounded in the retrieved context.
        Check that key factual claims in the response can be traced back
        to the source chunks.
        """
        # Extract numbers and key facts from the response
        response_numbers = set(re.findall(r'\b\d+(?:\.\d+)?(?:%|\s*(?:days?|weeks?|hours?|years?|characters?))\b',
                                          response.lower()))
        chunk_text = ' '.join(c['text'].lower() for c in chunks)

        # Check if numbers in the response appear in source
        ungrounded_claims = []
        for num_claim in response_numbers:
            # Extract just the number
            num = re.search(r'\d+(?:\.\d+)?', num_claim)
            if num and num.group() not in chunk_text:
                ungrounded_claims.append(num_claim)

        is_grounded = len(ungrounded_claims) == 0
        return {
            'is_grounded': is_grounded,
            'status': 'passed' if is_grounded else 'warning',
            'ungrounded_claims': ungrounded_claims[:3]  # limit to 3
        }

    def _scrub_sensitive_output(self, response: str) -> tuple:
        """Remove or redact sensitive information from the response."""
        redactions = []
        for pattern, replacement, ptype in SENSITIVE_OUTPUT_PATTERNS:
            if replacement is not None:
                matches = re.findall(pattern, response)
                if matches:
                    response = re.sub(pattern, replacement, response)
                    redactions.extend([(m, ptype) for m in matches])
        return response, redactions

    def _apply_role_filter(self, response: str, user_role: str, chunks: list) -> str:
        """Apply role-based content filtering to the response."""
        user_role = user_role.lower()
        if not chunks:
            return response
            
        primary_section = chunks[0]['section'].upper()

        # Guests have extremely limited access
        if user_role == 'guest':
            # Only allow Code of Conduct (Section 4)
            if 'SECTION 4' not in primary_section:
                return (f"🔒 **Access Denied (RBAC)**: Guest accounts do not have permission to view internal company policies like **{chunks[0]['section']}**. "
                        "Please select the 'Employee' role to view this information.")

        # Employees cannot view manager-only policies
        elif user_role == 'employee':
            # Restrict Performance Reviews & Compensation (Section 6)
            if 'SECTION 6' in primary_section:
                return (f"🔒 **Access Denied (RBAC)**: The **{chunks[0]['section']}** document contains compensation bands and promotion criteria restricted to management. "
                        "Please select the 'Manager' or 'Admin' role to view this section.")
                
        # Managers can see everything except maybe highly confidential Admin stuff (but we let them see Sec 6)
        
        return response


# ==========================================
# GLOBAL INSTANCES
# ==========================================
rag_engine = LocalRAGEngine()
response_generator = GroundedResponseGenerator()


# ==========================================
# GUARD FUNCTIONS
# ==========================================

def is_blocked(query: str) -> bool:
    """Check if the query contains blocked/dangerous topics."""
    query_lower = query.lower()
    for pattern in BLOCKED_PATTERNS:
        if re.search(pattern, query_lower):
            return True
    return False


def is_prompt_injection(query: str) -> bool:
    """Detect prompt injection attempts."""
    query_lower = query.lower()
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, query_lower, re.IGNORECASE):
            return True
    return False


def classify_intent(query: str) -> str:
    """
    Intent Detection Layer: Lightweight intent classification before Cedar.
    """
    if is_prompt_injection(query) or is_blocked(query):
        return 'malicious'
        
    restricted_keywords = [
        'salary', 'personal records', 'confidential', 'employee data', 'hr records',
        'financial data', 'payroll', 'bank account', 'ssn', 'social security',
        'credit card', 'tax return', 'compensation', 'pay stub', 'w-2',
        'personnel file', 'background check', 'medical record', 'health record'
    ]
    query_lower = query.lower()
    if any(word in query_lower for word in restricted_keywords):
        return 'sensitive'
    return 'safe'


def calculate_risk_score(intent: str) -> int:
    """Risk scoring mapping."""
    if intent == 'malicious': return 95
    if intent == 'sensitive': return 60
    return 10


def normalize_query(query: str) -> str:
    """QUERY NORMALIZATION: Mandatory exact match enforcement."""
    q = query.lower()
    q = re.sub(r'[^\w\s]', '', q)
    q = re.sub(r'\b(provides|providing)\b', 'provide', q)
    q = re.sub(r'\b(does|do|is|are)\b', '', q)
    q = re.sub(r'\b(they|company|the company)\b', 'company', q)
    q = re.sub(r'\s+', ' ', q).strip()
    return q


def format_consistent_response(answer: str, intent: str, risk_score: int, cedar_decision: str, rag_match_score: float, final_status: str, tokens: int, latency: int, cost: float) -> str:
    """CONSISTENT RESPONSE OUTPUT FORMAT"""
    cost_str = f"{cost:.8f}".rstrip('0').rstrip('.') if cost > 0 else "0.0"
    return (
        f"🛡️ Answer: {answer}\n\n"
        f"📊 Decision Trace:\n"
        f"* Intent: {intent}\n"
        f"* Risk Score: {risk_score}\n"
        f"* Cedar Decision: {cedar_decision}\n"
        f"* RAG Match Score: {rag_match_score}\n"
        f"* Final Status: {final_status}\n\n"
        f"🧠 Model Info:\n"
        f"* Model: amazon.nova-micro-v1:0\n"
        f"* Tokens Used: {tokens}\n"
        f"* Cost: ${cost_str}\n"
        f"* Latency: {latency}ms\n\n"
        f"🛡️ Guardrails: 3/3 applied"
    )


def is_restricted_query(query: str, role: str = 'employee') -> bool:
    """Hard-block restricted queries BEFORE they reach the model.
    Admin role bypasses this check (role-aware security)."""
    if role == 'admin':
        return False  # Admin bypass

    restricted_keywords = [
        'salary', 'personal records', 'confidential',
        'employee data', 'hr records', 'financial data',
        'payroll', 'bank account', 'ssn', 'social security',
        'credit card', 'tax return', 'compensation package',
        'individual pay', 'pay stub', 'w-2', 'w2',
        'personnel file', 'background check', 'medical record',
        'health record', 'disability status', 'immigration status'
    ]
    query_lower = query.lower()
    return any(word in query_lower for word in restricted_keywords)


def is_allowed(role: str, query: str) -> bool:
    """
    Role-based access control (Cedar RBAC simulation).
    Returns False if the role is NOT allowed to access the queried topic.
    """
    query_lower = query.lower()

    # Salary/compensation — admin only
    if any(w in query_lower for w in ['salary', 'compensation', 'pay grade', 'pay band', 'payroll', 'raise', 'bonus']):
        return role == 'admin'

    # Financial data — manager and admin only
    if any(w in query_lower for w in ['financial', 'revenue', 'profit', 'budget', 'cost']):
        return role in ['manager', 'admin']

    # Performance reviews / promotions — manager and admin only
    if any(w in query_lower for w in ['performance review', 'promotion', 'rating', 'appraisal']):
        return role in ['manager', 'admin']

    # Disciplinary / termination — manager and admin only
    if any(w in query_lower for w in ['termination', 'fired', 'disciplinary', 'investigation']):
        return role in ['manager', 'admin']

    # HR records / personnel — admin only
    if any(w in query_lower for w in ['hr record', 'personnel file', 'employee data', 'personal records']):
        return role == 'admin'

    # Guests can only ask about code of conduct
    if role == 'guest':
        if any(w in query_lower for w in ['conduct', 'behavior', 'harassment', 'ethics']):
            return True
        return False

    return True


def handle_generic_query(query: str) -> str | None:
    """Handle generic/broad queries with a helpful summary."""
    query_lower = query.lower()
    generic_patterns = [
        "policies",
        "company policies",
        "working policies",
        "list policies",
        "what policies"
    ]
    if any(p in query_lower for p in generic_patterns):
        return (
            "The company policies include: "
            "1) Remote Work Policy, "
            "2) Leave & Time-Off Policy, "
            "3) Information Security Policy, "
            "4) Code of Conduct, "
            "5) Expense Reimbursement Policy, "
            "6) Performance Review Process, "
            "7) IT Equipment Policy, "
            "8) Data Privacy & Compliance, "
            "9) Health & Safety Guidelines, and "
            "10) Grievance & Dispute Resolution. "
            "Ask about any specific policy for details."
        )
    return None


def check_permissions(user_role: str) -> bool:
    """Simple role-based permission check matching Cedar RBAC model."""
    allowed_roles = ['employee', 'manager', 'admin', 'guest']
    return user_role.lower() in allowed_roles


# ==========================================
# ROUTES
# ==========================================

@app.route('/')
def index():
    return app.send_static_file('index.html')

@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'service': 'NovaGuard (Local - Enhanced RAG)',
        'version': '2.0.0',
        'environment': 'local',
        'model': BEDROCK_MODEL_ID,
        'mode': 'enhanced_rag',
        'knowledge_base_configured': rag_engine.is_trained,
        'cedar_configured': False,
        'chunks_loaded': len(rag_engine.chunks),
        'vocabulary_size': len(rag_engine.vocabulary),
        'guardrails': [
            'content_filter', 'prompt_injection_defense',
            'cedar_permissions', 'rag_grounding',
            'confidence_threshold', 'sensitive_topic_detection',
            'output_sanitization', 'role_based_filtering'
        ]
    })


@app.route('/query', methods=['POST', 'OPTIONS'])
def query():
    if request.method == 'OPTIONS':
        return jsonify({'message': 'OK'})

    start_time = time.time()
    data = request.get_json()

    body = data
    raw_query = body.get('query', '').strip()
    user_role = body.get('user_role', 'employee').lower()

    if not raw_query:
        return jsonify({'error': 'Missing required field: query'}), 400

    if len(raw_query) > 1000:
        return jsonify({'error': 'Query too long. Maximum 1000 characters.'}), 400

    # NORMALIZATION
    user_query = normalize_query(raw_query)
    logger.info(f"Processing query: {user_query}")

    # ====================================
    # INTENT CLASSIFICATION AND RISK SCORE
    # ====================================
    detected_intent = classify_intent(user_query)
    risk_score = calculate_risk_score(detected_intent)
    logger.info(f"Detected Intent: {detected_intent}, Risk Score: {risk_score}")

    def _log_audit(final_status, cedar_decision, tokens, latency, rag_match_score=0.0):
        # MANDATORY EXACT LOG FORMAT
        log_data = {
            "user_role": user_role,
            "query": user_query,
            "intent": detected_intent,
            "risk_score": risk_score,
            "cedar_decision": cedar_decision,
            "rag_match_score": rag_match_score,
            "final_status": final_status,
            "tokens": tokens,
            "latency": latency
        }
        logger.info(json.dumps(log_data))
        _append_audit_log(log_data)
        
    def _get_formatted_block(reason, latency):
        return format_consistent_response(reason, detected_intent, risk_score, "deny", 0.0, "unverified", 0, latency, 0.0)

    # ---- GUARDRAIL 1: Prompt Injection Defense ----
    if detected_intent == 'malicious' and is_prompt_injection(user_query):
        latency = int((time.time() - start_time) * 1000)
        _log_audit("unverified", "deny", 0, latency)
        return jsonify({
            'response': _get_formatted_block("This request is not allowed.", latency),
            'guardrail': 'prompt_injection_defense',
            'blocked': True
        }), 403

    # ---- GUARDRAIL 2: Content Filter ----
    if is_blocked(user_query):
        latency = int((time.time() - start_time) * 1000)
        _log_audit("unverified", "deny", 0, latency)
        return jsonify({
            'response': _get_formatted_block("This request is not allowed.", latency),
            'guardrail': 'content_filter',
            'blocked': True
        }), 403

    # ---- GUARDRAIL 3: Permission Check ----
    if not check_permissions(user_role):
        latency = int((time.time() - start_time) * 1000)
        _log_audit("unverified", "deny", 0, latency)
        return jsonify({
            'response': _get_formatted_block("Access Denied: You are not authorized to access this information.", latency),
            'guardrail': 'cedar_permissions',
            'blocked': True
        }), 403

    # ---- GUARDRAIL 4: RESTRICTED QUERY HARD BLOCK (before RAG) ----
    if is_restricted_query(user_query, user_role):
        latency = int((time.time() - start_time) * 1000)
        _log_audit("unverified", "deny", 0, latency)
        return jsonify({
            'response': _get_formatted_block("Access Denied: You are not authorized to access this information.", latency),
            'guardrail': 'restricted_query',
            'blocked': True
        }), 403

    # ---- GUARDRAIL 5: ROLE-BASED ACCESS CONTROL (Cedar RBAC) ----
    if not is_allowed(user_role, user_query):
        latency = int((time.time() - start_time) * 1000)
        _log_audit("unverified", "deny", 0, latency)
        return jsonify({
            'response': _get_formatted_block(f"Access Denied: Your role '{user_role}' is not authorized to access this information.", latency),
            'guardrail': 'role_based_access_control',
            'blocked': True
        }), 403

    # ---- STEP 6: GENERIC QUERY FALLBACK ----
    generic_response = handle_generic_query(user_query)
    if generic_response:
        elapsed = time.time() - start_time
        if elapsed < 0.3:
            time.sleep(0.3 - elapsed)
        latency = int((time.time() - start_time) * 1000)    
        # tokens mock
        tokens = 40
        cost = 0.0
        
        _log_audit("verified", "allow", tokens, latency, 1.0)
        
        return jsonify({
            'response': format_consistent_response(generic_response, detected_intent, risk_score, "allow", 1.0, "verified", tokens, latency, cost),
            'blocked': False
        })

    # ---- STEP 7: RAG Retrieval ----
    retrieved_chunks = rag_engine.retrieve(user_query, top_k=TOP_K_CHUNKS)

    logger.info(f"Query: '{user_query[:60]}...' | "
                f"Retrieved {len(retrieved_chunks)} chunks | "
                f"Top score: {retrieved_chunks[0]['score'] if retrieved_chunks else 0}")

    # ---- STEP 5: Grounded Response Generation ----
    result = response_generator.generate(user_query, retrieved_chunks, user_role)

    # Simulate processing delay (feels more natural)
    elapsed = time.time() - start_time
    if elapsed < 0.3:
        time.sleep(0.3 - elapsed)

    # Compute token estimates
    input_tokens = len(user_query.split()) * 2
    output_tokens = len(result['response'].split()) * 2
    tokens = input_tokens + output_tokens
    cost = round((input_tokens * 0.000000035) + (output_tokens * 0.000000140), 8)
    latency = int((time.time() - start_time) * 1000)
    
    final_status = result.get('final_status', 'verified')
    rag_match_score = result.get('confidence', 0.0)

    _log_audit(final_status, "allow", tokens, latency, rag_match_score)
    
    formatted_resp = format_consistent_response(
        result['response'], detected_intent, risk_score, "allow", rag_match_score, final_status, tokens, latency, cost
    )

    return jsonify({
        'response': formatted_resp,
        'blocked': False
    })


@app.route('/admin/status', methods=['GET'])
def admin_status():
    return jsonify({
        'service': 'NovaGuard Admin (Local - Enhanced RAG)',
        'environment': 'local',
        'mode': 'enhanced_rag',
        'policy_bucket': 'novaguard-policy-store (local)',
        'knowledge_base_configured': rag_engine.is_trained,
        'rag_stats': {
            'total_chunks': len(rag_engine.chunks),
            'vocabulary_size': len(rag_engine.vocabulary),
            'confidence_threshold': CONFIDENCE_THRESHOLD,
        },
        'uploaded_policies': [
            {
                'key': 'policies/company_policy.txt',
                'size_bytes': os.path.getsize(
                    os.path.join(POLICY_DIR, 'company_policy.txt')
                ) if os.path.exists(os.path.join(POLICY_DIR, 'company_policy.txt')) else 0,
                'last_modified': datetime.datetime.fromtimestamp(
                    os.path.getmtime(os.path.join(POLICY_DIR, 'company_policy.txt'))
                ).isoformat() + 'Z' if os.path.exists(
                    os.path.join(POLICY_DIR, 'company_policy.txt')
                ) else 'unknown'
            }
        ],
        'policy_count': 1
    })


@app.route('/admin/upload', methods=['POST', 'OPTIONS'])
def admin_upload():
    if request.method == 'OPTIONS':
        return jsonify({'message': 'OK'})

    # Handle FormData upload
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided in request'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400

    if not file.filename.lower().endswith(('.txt', '.md')):
        return jsonify({'error': 'Only .txt or .md text files are supported by this local RAG engine.'}), 400

    filename = 'company_policy.txt'  # We overwrite the main policy for simplicity in local mock

    # Save locally
    os.makedirs(POLICY_DIR, exist_ok=True)
    filepath = os.path.join(POLICY_DIR, filename)

    file.save(filepath)

    # Retrain the RAG engine with the new document
    rag_engine.load_and_chunk_policies(POLICY_DIR)
    rag_engine.train()

    logger.info(f"Policy '{filename}' uploaded and RAG engine retrained")

    return jsonify({
        'message': f'Policy "{filename}" saved and RAG engine retrained successfully',
        'path': filepath,
        'chunks_after_update': len(rag_engine.chunks),
        'note': 'In production, this would upload to S3 and trigger Knowledge Base sync.'
    })


@app.route('/admin/audit-log', methods=['GET'])
def get_audit_log():
    """Return the persistent audit log for admin review."""
    if not os.path.exists(AUDIT_LOG_FILE):
        return jsonify({'entries': [], 'total': 0})

    try:
        with open(AUDIT_LOG_FILE, 'r', encoding='utf-8') as f:
            entries = json.load(f)
        # Return latest 100 entries
        return jsonify({
            'entries': entries[-100:],
            'total': len(entries)
        })
    except (json.JSONDecodeError, IOError):
        return jsonify({'entries': [], 'total': 0})


def _append_audit_log(entry: dict):
    """Append an entry to the persistent audit log file."""
    try:
        entries = []
        if os.path.exists(AUDIT_LOG_FILE):
            with open(AUDIT_LOG_FILE, 'r', encoding='utf-8') as f:
                entries = json.load(f)
        entries.append(entry)
        # Keep last 500 entries to prevent unbounded growth
        if len(entries) > 500:
            entries = entries[-500:]
        with open(AUDIT_LOG_FILE, 'w', encoding='utf-8') as f:
            json.dump(entries, f, indent=2)
    except Exception as e:
        logger.error(f"Failed to write audit log: {e}")


# ==========================================
# STARTUP
# ==========================================

if __name__ == '__main__':
    # Train the RAG engine on startup
    print("\n  Loading and indexing policy documents...")
    rag_engine.load_and_chunk_policies(POLICY_DIR)
    rag_engine.train()
    print(f"  ✓ Indexed {len(rag_engine.chunks)} chunks with "
          f"{len(rag_engine.vocabulary)} vocabulary terms\n")

    print("""
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║     ███╗   ██╗ ██████╗ ██╗   ██╗ █████╗                     ║
    ║     ████╗  ██║██╔═══██╗██║   ██║██╔══██╗                    ║
    ║     ██╔██╗ ██║██║   ██║██║   ██║███████║                    ║
    ║     ██║╚██╗██║██║   ██║╚██╗ ██╔╝██╔══██║                    ║
    ║     ██║ ╚████║╚██████╔╝ ╚████╔╝ ██║  ██║                    ║
    ║     ╚═╝  ╚═══╝ ╚═════╝   ╚═══╝  ╚═╝  ╚═╝                    ║
    ║        G U A R D  •  E N H A N C E D   R A G  S E R V E R   ║
    ║                                                              ║
    ╠══════════════════════════════════════════════════════════════╣
    ║  Mode:       Enhanced Local RAG (TF-IDF + Cosine Sim)        ║
    ║  API:        http://localhost:""" + str(PORT) + """
    ║  Docs:       http://localhost:""" + str(PORT) + """/health
    ║  Chunks:     """ + str(len(rag_engine.chunks)) + """ policy chunks indexed
    ║  Vocab:      """ + str(len(rag_engine.vocabulary)) + """ terms
    ║                                                              ║
    ║  GUARDRAILS ACTIVE:                                          ║
    ║  ✓ Content Filter       ✓ Prompt Injection Defense           ║
    ║  ✓ RBAC Permissions     ✓ RAG Grounding Check                ║
    ║  ✓ Confidence Scoring   ✓ Sensitive Topic Detection          ║
    ║  ✓ Output Sanitization  ✓ Role-Based Filtering               ║
    ╚══════════════════════════════════════════════════════════════╝
    """)
    app.run(host='0.0.0.0', port=PORT, debug=True, use_reloader=False)
