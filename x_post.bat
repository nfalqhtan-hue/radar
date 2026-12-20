@echo off
rem Daily X post at 13:00, with a 21:00 retry if the PC was asleep (Task Scheduler task "Radar X daily"); x_post.py skips if already posted today. Output goes to x_post_run.log; results also in x_post.log.
cd /d "%~dp0"
echo ===== %date% %time% =====
python x_post.py --post
