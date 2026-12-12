# Submission checklist (human steps)

Build: `uv run python scripts/build_ship.py --results results/` (use `--results scripts/fixtures/results_sample` for sample data only).
Outputs: `site/index.html`, `deck/tripline.pdf`, `deck/slides/*.png`, `video/tripline.mp4` (PDF and MP4 are git-ignored; attach to a release).

Still to do by hand:
- [ ] Rebuild with the real `results/` and check that no "SAMPLE DATA" banner remains.
- [ ] Optional: record a voiceover over `video/tripline.mp4` (it is silent, with on-screen captions).
- [ ] Upload the video and the deck; host `site/` (any static host) and paste the demo URL: `<DEMO_URL>`.
- [ ] Fill in the submission form fields (team, track, description): `<FORM_FIELDS>`.
- [ ] Confirm the repo URL in the reproduce section is the public one.
