"""
==============================================================================
BPMN Architect Service - Diagram Storage Engine (Per-ID Folder & Versioning)
==============================================================================
Provides file-system-backed persistence for BPMN diagrams, SVGs, metadata,
and immutable published version snapshots.

Directory Layout:
  diagram_storage/
    {id}/
      diagram.bpmn      # Active editable draft XML
      diagram.svg       # Active draft pre-rendered SVG
      metadata.json     # Metadata + versions manifest
      versions/
        1.0.bpmn        # Frozen published snapshot XML
        1.0.svg         # Frozen published snapshot SVG
==============================================================================
"""

import os
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Dict, Any, Tuple

import config
from components.database import db, normalize_folder_path


# Whitelist pattern for diagram IDs and version tags
ID_PATTERN = re.compile(r"^[a-zA-Z0-9_\-]+$")
VERSION_PATTERN = re.compile(r"^[a-zA-Z0-9._\-]{1,32}$")


def sanitize_diagram_id(diagram_id: str) -> str:
    """
    Validates and sanitizes a base diagram ID string.
    Raises ValueError if characters outside [a-zA-Z0-9_-] are present.
    """
    cleaned = diagram_id.strip()
    if not cleaned or not ID_PATTERN.match(cleaned) or ".." in cleaned:
        raise ValueError(
            f"Invalid diagram ID '{diagram_id}'. Only alphanumeric characters, dashes, and underscores are permitted."
        )
    return cleaned


def sanitize_version(version: str) -> str:
    """Validates a published version string (e.g. '1.0', '1.2', 'v2-final')."""
    cleaned = version.strip()
    if not cleaned or not VERSION_PATTERN.match(cleaned) or ".." in cleaned or cleaned.startswith("."):
        raise ValueError(
            f"Invalid version '{version}'. Use alphanumeric characters, dots, dashes, or underscores (max 32 chars)."
        )
    return cleaned


def parse_diagram_ref(diagram_ref: str) -> Tuple[str, Optional[str]]:
    """
    Parses a diagram reference that may include '@version' (e.g. 'A2nX5VOZAp1W@1.2').
    Returns (clean_id, clean_version_or_None).
    """
    raw = (diagram_ref or "").strip()
    if "@" in raw:
        parts = raw.split("@", 1)
        return sanitize_diagram_id(parts[0]), sanitize_version(parts[1])
    return sanitize_diagram_id(raw), None


def generate_unique_id(length: int = 12) -> str:
    """Generates a URL-safe, collision-resistant unique identifier for new diagrams."""
    token = secrets.token_urlsafe(length)[:length]
    return token.replace("-", "A").replace("_", "B")


class StorageManager:
    """Handles per-ID folder persistence, versioning, and SQL index synchronization."""

    def __init__(self, storage_path: Path = config.STORAGE_PATH):
        self.storage_path = storage_path
        self.storage_path.mkdir(parents=True, exist_ok=True)

    def _get_diagram_dir(self, diagram_id: str) -> Path:
        clean_id = sanitize_diagram_id(diagram_id)
        return self.storage_path / clean_id

    def _get_paths(self, diagram_id: str) -> Tuple[Path, Path, Path]:
        """Returns (bpmn_path, svg_path, meta_path) inside diagram_storage/{id}/."""
        d_dir = self._get_diagram_dir(diagram_id)
        return d_dir / "diagram.bpmn", d_dir / "diagram.svg", d_dir / "metadata.json"

    def _get_version_paths(self, diagram_id: str, version: str) -> Tuple[Path, Path]:
        d_dir = self._get_diagram_dir(diagram_id)
        clean_v = sanitize_version(version)
        v_dir = d_dir / "versions"
        return v_dir / f"{clean_v}.bpmn", v_dir / f"{clean_v}.svg"

    def _atomic_write_text(self, destination: Path, content: str):
        """Writes text content to a temporary sibling file and renames it atomically."""
        destination.parent.mkdir(parents=True, exist_ok=True)
        temp_file = destination.with_suffix(destination.suffix + ".tmp")
        with open(temp_file, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(temp_file, destination)

    def create_diagram(
        self,
        friendly_name: str,
        project_name: str,
        project_description: str,
        author: str,
        initial_xml: Optional[str] = None,
        custom_id: Optional[str] = None,
        visibility: Optional[str] = None,
        folder_path: Optional[str] = None,
        diagram_type: str = "bpmn",
    ) -> Dict[str, Any]:
        """Initializes a new diagram folder on disk with metadata and starter BPMN XML."""
        diagram_id = sanitize_diagram_id(custom_id) if custom_id else generate_unique_id()
        bpmn_file, _, meta_file = self._get_paths(diagram_id)

        now_iso = datetime.now(timezone.utc).isoformat()

        if not initial_xml or not initial_xml.strip():
            initial_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" '
                'xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" '
                'xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" '
                'id="Definitions_1" targetNamespace="http://bpmn.io/schema/bpmn">\n'
                f'  <bpmn:process id="Process_{diagram_id}" isExecutable="false">\n'
                '    <bpmn:startEvent id="StartEvent_1" name="Start"/>\n'
                '  </bpmn:process>\n'
                '  <bpmndi:BPMNDiagram id="BPMNDiagram_1">\n'
                f'    <bpmndi:BPMNPlane id="BPMNPlane_1" bpmnElement="Process_{diagram_id}">\n'
                '      <bpmndi:BPMNShape id="_BPMNShape_StartEvent_1" bpmnElement="StartEvent_1">\n'
                '        <dc:Bounds x="179" y="99" width="36" height="36"/>\n'
                '      </bpmndi:BPMNShape>\n'
                '    </bpmndi:BPMNPlane>\n'
                '  </bpmndi:BPMNDiagram>\n'
                '</bpmn:definitions>'
            )

        self._atomic_write_text(bpmn_file, initial_xml)

        resolved_visibility = config.DEFAULT_DIAGRAM_VISIBILITY
        if config.ALLOW_PRIVATE_DIAGRAMS and visibility in ("public", "private"):
            resolved_visibility = visibility

        metadata = {
            "id": diagram_id,
            "friendly_name": friendly_name.strip(),
            "project_name": project_name.strip() if project_name else "",
            "project_description": project_description.strip() if project_description else "",
            "author": author,
            "last_edited_by": author,
            "visibility": resolved_visibility,
            "folder_path": normalize_folder_path(folder_path),
            "is_final": False,
            "finalized_by": None,
            "finalized_at": None,
            "latest_version": None,
            "versions": [],
            "diagram_type": diagram_type or "bpmn",
            "created_at": now_iso,
            "updated_at": now_iso,
            "is_deleted": False,
            "has_svg": False,
        }

        self._atomic_write_text(meta_file, json.dumps(metadata, indent=2))
        db.upsert_diagram(metadata)
        return metadata

    def get_metadata(self, diagram_id: str) -> Optional[Dict[str, Any]]:
        """Reads diagram metadata from diagram_storage/{id}/metadata.json."""
        _, _, meta_file = self._get_paths(diagram_id)
        if not meta_file.exists():
            return None

        try:
            with open(meta_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                data.setdefault("versions", [])
                data.setdefault("latest_version", None)
                return data
        except Exception as e:
            print(f"[Storage Warning] Could not read metadata for {diagram_id}: {e}")
            return None

    def update_metadata(self, diagram_id: str, updates: Dict[str, Any], editor: str) -> Optional[Dict[str, Any]]:
        """Updates metadata fields on disk and in SQL."""
        meta = self.get_metadata(diagram_id)
        if not meta:
            return None

        for field in (
            "friendly_name",
            "project_name",
            "project_description",
            "is_deleted",
            "visibility",
            "folder_path",
            "is_final",
            "finalized_by",
            "finalized_at",
        ):
            if field in updates and updates[field] is not None:
                meta[field] = updates[field]

        if "folder_path" in meta and meta["folder_path"] is not None:
            meta["folder_path"] = normalize_folder_path(meta["folder_path"])
        meta["last_edited_by"] = editor
        meta["updated_at"] = datetime.now(timezone.utc).isoformat()

        _, svg_file, meta_file = self._get_paths(diagram_id)
        meta["has_svg"] = svg_file.exists()
        self._atomic_write_text(meta_file, json.dumps(meta, indent=2))
        db.upsert_diagram(meta)
        return meta

    def save_diagram(
        self,
        diagram_id: str,
        bpmn_xml: str,
        sanitized_svg: Optional[str],
        editor: str,
        metadata_updates: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Atomically writes active draft XML + SVG and updates metadata."""
        bpmn_file, svg_file, meta_file = self._get_paths(diagram_id)
        self._atomic_write_text(bpmn_file, bpmn_xml)

        if sanitized_svg and sanitized_svg.strip():
            self._atomic_write_text(svg_file, sanitized_svg)

        meta = self.get_metadata(diagram_id)
        if not meta:
            meta = {
                "id": diagram_id,
                "friendly_name": diagram_id,
                "project_name": "",
                "project_description": "",
                "author": editor,
                "latest_version": None,
                "versions": [],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }

        if metadata_updates:
            for k in (
                "friendly_name",
                "project_name",
                "project_description",
                "visibility",
                "folder_path",
                "is_final",
                "finalized_by",
                "finalized_at",
            ):
                if k in metadata_updates and metadata_updates[k] is not None:
                    meta[k] = metadata_updates[k]

        if "folder_path" in meta and meta["folder_path"] is not None:
            meta["folder_path"] = normalize_folder_path(meta["folder_path"])
        meta["last_edited_by"] = editor
        meta["updated_at"] = datetime.now(timezone.utc).isoformat()
        meta["has_svg"] = svg_file.exists()

        self._atomic_write_text(meta_file, json.dumps(meta, indent=2))
        db.upsert_diagram(meta)
        return meta

    def publish_version(
        self,
        diagram_id: str,
        version: str,
        publisher: str,
        notes: str = "",
    ) -> Dict[str, Any]:
        """
        Freezes the current active draft XML & SVG into `versions/{version}.bpmn`
        and `versions/{version}.svg`, updating `latest_version` and `versions`.
        """
        clean_v = sanitize_version(version)
        meta = self.get_metadata(diagram_id)
        if not meta:
            raise FileNotFoundError(f"Diagram '{diagram_id}' not found.")

        versions: List[Dict[str, Any]] = list(meta.get("versions") or [])
        if any(v.get("version") == clean_v for v in versions):
            raise ValueError(f"Version '{clean_v}' already exists for diagram '{diagram_id}'.")

        draft_xml = self.read_bpmn(diagram_id)
        if not draft_xml:
            raise FileNotFoundError("Active draft BPMN XML not found on disk.")
        draft_svg = self.read_svg(diagram_id)

        v_bpmn_file, v_svg_file = self._get_version_paths(diagram_id, clean_v)
        self._atomic_write_text(v_bpmn_file, draft_xml)
        if draft_svg:
            self._atomic_write_text(v_svg_file, draft_svg)

        now_iso = datetime.now(timezone.utc).isoformat()
        entry = {
            "version": clean_v,
            "published_by": publisher,
            "published_at": now_iso,
            "notes": (notes or "").strip(),
        }
        versions.append(entry)

        meta["versions"] = versions
        meta["latest_version"] = clean_v
        meta["last_edited_by"] = publisher
        meta["updated_at"] = now_iso

        _, svg_file, meta_file = self._get_paths(diagram_id)
        meta["has_svg"] = svg_file.exists() or v_svg_file.exists()
        self._atomic_write_text(meta_file, json.dumps(meta, indent=2))
        db.upsert_diagram(meta)
        return meta

    def read_bpmn(self, diagram_id: str, version: Optional[str] = None) -> Optional[str]:
        """Reads BPMN XML for the active draft or a specific published version."""
        if version:
            v_bpmn, _ = self._get_version_paths(diagram_id, version)
            if not v_bpmn.exists():
                return None
            with open(v_bpmn, "r", encoding="utf-8") as f:
                return f.read()

        bpmn_file, _, _ = self._get_paths(diagram_id)
        if not bpmn_file.exists():
            return None
        with open(bpmn_file, "r", encoding="utf-8") as f:
            return f.read()

    def read_svg(self, diagram_id: str, version: Optional[str] = None) -> Optional[str]:
        """Reads pre-rendered SVG for the active draft or a specific published version."""
        if version:
            _, v_svg = self._get_version_paths(diagram_id, version)
            if not v_svg.exists():
                return None
            with open(v_svg, "r", encoding="utf-8") as f:
                return f.read()

        _, svg_file, _ = self._get_paths(diagram_id)
        if not svg_file.exists():
            return None
        with open(svg_file, "r", encoding="utf-8") as f:
            return f.read()

    def list_diagrams(self, include_deleted: bool = False) -> List[Dict[str, Any]]:
        """Lists all diagram folders present in storage."""
        results = []
        if not self.storage_path.exists():
            return results

        dirs = [d for d in self.storage_path.iterdir() if d.is_dir() and (d / "metadata.json").exists()]
        dirs.sort(key=lambda d: (d / "metadata.json").stat().st_mtime, reverse=True)

        for d_dir in dirs:
            meta_file = d_dir / "metadata.json"
            try:
                with open(meta_file, "r", encoding="utf-8") as f:
                    meta = json.load(f)

                if not include_deleted and meta.get("is_deleted", False):
                    continue

                meta["has_svg"] = (d_dir / "diagram.svg").exists()
                meta.setdefault("versions", [])
                meta.setdefault("latest_version", None)
                results.append(meta)
            except Exception as e:
                print(f"[Storage Warning] Skipped unreadable metadata {meta_file}: {e}")

        return results

    def soft_delete(self, diagram_id: str, editor: str) -> bool:
        """Flags a diagram as deleted without unlinking the underlying folder from disk."""
        meta = self.get_metadata(diagram_id)
        if not meta:
            return False
        meta["is_deleted"] = True
        meta["last_edited_by"] = editor
        meta["updated_at"] = datetime.now(timezone.utc).isoformat()
        _, svg_file, meta_file = self._get_paths(diagram_id)
        meta["has_svg"] = svg_file.exists()
        self._atomic_write_text(meta_file, json.dumps(meta, indent=2))
        db.upsert_diagram(meta)
        return True


# Global storage manager singleton
storage = StorageManager()
