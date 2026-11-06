# SP-16 — Mídia: sanitização, perfil de exportação e detecção de reuso

| Campo | Valor |
|---|---|
| Documento | `ARQ-ANTIDETECT-YT-006-PRD-SP16` |
| Versão | 1.0 |
| Fase | 4 — Mídia (ALT-002 Frente A) |
| Depende de | SP-03-R2, SP-04-R2, SP-10 |
| Requisitos | R-MED-01…08, D-13 |

---

## 1. Objetivo

Sanitizar integralmente arquivos de vídeo e thumbnail no staging de cada perfil, aplicar perfil de exportação fixo por canal, renomear segundo a persona, verificar ausência total de metadados residuais (fail-closed) e bloquear reuso entre canais por hash perceptual de quadros e impressão de áudio.

---

## 2. Entregáveis

| Arquivo | Conteúdo |
|---|---|
| `crates/core/src/media.rs` | Sanitizador de vídeo e thumbnail, perfil de exportação fixo por canal, nomeação pela persona, verificação pós-saneamento fail-closed e detector de reuso (hash perceptual + impressão de áudio + override de admin) |

---

## 3. Critério de aceitação

- [ ] Vídeo com metadados de editor, data e GPS sai sem nenhum deles (`R-MED-02`)
- [ ] Thumbnail com EXIF sai sem EXIF, XMP, IPTC e ICC (`R-MED-03`)
- [ ] Dois canais do mesmo cohort recebem perfis de exportação diferentes; o mesmo canal recebe sempre o mesmo (`R-MED-04`)
- [ ] Nome do arquivo final segue a persona e não contém o nome original (`R-MED-05`)
- [ ] Mesmo vídeo enviado para dois canais é bloqueado (`R-MED-07`, `D-13`)
- [ ] Arquivo com metadado residual é descartado (`R-MED-08`, fail-closed)
