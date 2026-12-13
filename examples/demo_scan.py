from pqc_cbom_scan import build_cyclonedx_cbom, scan_path

rep = scan_path(".")
print("Readiness Score:", rep.readiness_score)
print("CBOM components:", len(build_cyclonedx_cbom(rep)["components"]))
