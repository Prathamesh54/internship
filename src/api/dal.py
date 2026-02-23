from typing import Optional, List
from uuid import UUID
from pypika import Table, PostgreSQLQuery, Parameter
from core.connector.connector_async_postgres import get_connection


class VulnerabilityDAL:

    def __init__(self):
        # MASTER DB schema
        self.schema = "public"

        self.vuln = Table("vulnerabilities", schema=self.schema)
        self.cvss = Table("cvss_scores", schema=self.schema)
        self.cwe = Table("vulnerability_cwes", schema=self.schema)
        self.metadata = Table("vulnerability_metadata", schema=self.schema)
        self.owasp = Table("vulnerability_owasp_prr", schema=self.schema)
        self.refs = Table("vulnerability_references", schema=self.schema)
        self.versions = Table("vulnerability_versions", schema=self.schema)
        self.projects = Table("affected_projects", schema=self.schema)

    async def list_vulnerabilities(self):
        conn = await get_connection(self.schema)

        query = (
            PostgreSQLQuery.from_(self.vuln)
            .select(
                self.vuln.id,
                self.vuln.vuln_id.as_("vulnId"),
                self.vuln.title,
                self.vuln.severity,
                self.vuln.published,
            )
            .orderby(self.vuln.published, order="desc")
        )

        return await conn.get_all(query.get_sql())

    async def get_vulnerability(self, vuln_id: UUID):
        conn = await get_connection(self.schema)

        query = (
            PostgreSQLQuery.from_(self.vuln)
            .select(
                self.vuln.id,
                self.vuln.vuln_id.as_("vulnId"),
                self.vuln.source,
                self.vuln.title,
                self.vuln.subtitle,
                self.vuln.description,
                self.vuln.detail,
                self.vuln.recommendation,
                self.vuln.severity,
                self.vuln.published,
                self.vuln.updated,
                self.vuln.created,
            )
            .where(self.vuln.id == Parameter("$1"))
        )

        return await conn.get(query.get_sql(), args=[str(vuln_id)])

    async def _get_all(self, table: Table, columns: list, vuln_id: UUID):
        conn = await get_connection(self.schema)

        query = (
            PostgreSQLQuery.from_(table)
            .select(*columns)
            .where(table.vulnerability_id == Parameter("$1"))
        )

        return await conn.get_all(query.get_sql(), args=[str(vuln_id)])

    async def get_cvss(self, vuln_id: UUID):
        return await self._get_all(
            self.cvss,
            [
                self.cvss.version,
                self.cvss.base_score,
                self.cvss.exploit_score,
                self.cvss.impact_score,
                self.cvss.vector,
            ],
            vuln_id,
        )

    async def get_cwes(self, vuln_id: UUID):
        return await self._get_all(
            self.cwe,
            [self.cwe.cwe_id],
            vuln_id,
        )

    async def get_metadata(self, vuln_id: UUID):
        conn = await get_connection(self.schema)

        query = (
            PostgreSQLQuery.from_(self.metadata)
            .select(
                self.metadata.credits,
                self.metadata.epss_percentile,
                self.metadata.epss_score,
            )
            .where(self.metadata.vulnerability_id == Parameter("$1"))
        )

        return await conn.get(query.get_sql(), args=[str(vuln_id)])

    async def get_owasp_prr(self, vuln_id: UUID):
        conn = await get_connection(self.schema)

        query = (
            PostgreSQLQuery.from_(self.owasp)
            .select(
                self.owasp.business_impact_score,
                self.owasp.likelihood_score,
                self.owasp.technical_impact_score,
                self.owasp.vector,
            )
            .where(self.owasp.vulnerability_id == Parameter("$1"))
        )

        return await conn.get(query.get_sql(), args=[str(vuln_id)])

    async def get_references(self, vuln_id: UUID):
        return await self._get_all(
            self.refs,
            [self.refs.reference_url],
            vuln_id,
        )

    async def get_versions(self, vuln_id: UUID):
        return await self._get_all(
            self.versions,
            [
                self.versions.type,
                self.versions.from_version,
                self.versions.to_version,
            ],
            vuln_id,
        )

    async def get_affected_projects(self, vuln_id: UUID):
        return await self._get_all(
            self.projects,
            [
                self.projects.project_id,
                self.projects.project_name,
                self.projects.version,
            ],
            vuln_id,
        )