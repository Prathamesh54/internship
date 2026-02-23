from pydantic import BaseModel
from typing import List, Optional
from uuid import UUID
from datetime import datetime


class VulnerabilityListItem(BaseModel):
    id: UUID
    vulnId: str
    title: str
    severity: str
    published: datetime


class CVSS(BaseModel):
    version: str
    baseScore: Optional[float]
    exploitScore: Optional[float]
    impactScore: Optional[float]
    vector: Optional[str]


class CWE(BaseModel):
    cweId: str


class VulnerabilityMetadata(BaseModel):
    credits: Optional[str]
    epssPercentile: Optional[float]
    epssScore: Optional[float]


class OWASPPRR(BaseModel):
    businessImpactScore: Optional[float]
    likelihoodScore: Optional[float]
    technicalImpactScore: Optional[float]
    vector: Optional[str]


class VulnerabilityReference(BaseModel):
    referenceUrl: str


class VulnerabilityVersion(BaseModel):
    type: str
    fromVersion: Optional[str]
    toVersion: Optional[str]


class AffectedProject(BaseModel):
    projectId: str
    projectName: str
    version: Optional[str]


class Vulnerability(BaseModel):
    id: UUID
    vulnId: str
    source: str
    title: str
    subtitle: Optional[str]
    description: str
    detail: Optional[str]
    recommendation: Optional[str]
    severity: str
    published: datetime
    updated: datetime
    created: datetime


class VulnerabilityDetail(Vulnerability):
    cvss: List[CVSS]
    cwes: List[CWE]
    metadata: Optional[VulnerabilityMetadata]
    owaspPrr: Optional[OWASPPRR]
    references: List[VulnerabilityReference]
    versions: List[VulnerabilityVersion]