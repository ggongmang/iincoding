@echo off

echo [1/3] PyInstaller 설치 확인...

python -m pip install pyinstaller --quiet



echo [2/3] exe 빌드 중... (몇 분 걸릴 수 있음)

python -m PyInstaller --name AI_IDS --onefile --console --collect-binaries xgboost --collect-data xgboost --collect-binaries scapy --collect-data scapy --add-data "templates;templates" --add-data "static;static" --add-data "models;models" --add-data "stream_buffer.csv;." --add-data "portscan_reference.json;." --hidden-import scapy.layers.all capture_server.py



echo [3/3] 완료. dist\AI_IDS.exe 를 실행하세요.

echo Npcap은 exe에 포함되지 않으므로, 실행할 컴퓨터에 미리 설치되어 있어야 합니다.

pause

