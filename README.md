# archive

비밀번호로 잠긴 개인 아카이브예요. 본문·사진·영상은 모두 암호화돼 `vault/`에 들어 있어요.

- `index.html` — 사이트 (비밀번호 입력 후 브라우저에서 복호화)
- `vault/meta.json` — 비밀번호로 감싼 키
- `vault/data.bin`, `vault/m/*.bin` — 암호화된 게시물과 미디어
- `tools/build.py` — 사이트를 다시 만드는 스크립트
