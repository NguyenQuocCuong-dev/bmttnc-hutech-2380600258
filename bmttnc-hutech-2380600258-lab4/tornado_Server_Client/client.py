# import asyncio
# import json

# import tornado.websocket

# SERVER_URL = "ws://localhost:8888/websocket/"


# async def send_and_receive(conn, message: str) -> dict:
#     """Send a plaintext message over WebSocket and parse the JSON AES response."""
#     await conn.write_message(message)
#     raw = await conn.read_message()
#     if raw is None:
#         raise ConnectionError("Server closed the connection")
#     return json.loads(raw)


# async def main_async(url: str = SERVER_URL) -> None:
#     try:
#         conn = await tornado.websocket.websocket_connect(
#             url,
#             ping_interval=10,
#             ping_timeout=10,
#         )
#     except Exception as exc:
#         print(f"Không thể kết nối tới {url}: {exc}")
#         returna

#     print(f"Đã kết nối tới {url}")
#     loop = asyncio.get_running_loop()

#     try:
#         while True:
#             message = await loop.run_in_executor(
#                 None, input, "Nhập thông điệp ('exit' để thoát): "
#             )
#             if message.strip().lower() == "exit":
#                 break
#             if not message:
#                 continue

#             response = await send_and_receive(conn, message)
#             print("--- Kết quả mã hóa từ Server ---")
#             print(f"Algorithm     : {response['algorithm']}")
#             print(f"IV (Base64)   : {response['iv']}")
#             print(f"Ciphertext B64: {response['ciphertext']}")
#             print(f"Encrypted Hex : {response['encrypted_hex']}")
#             print("--------------------------------")
#     except ConnectionError as exc:
#         print(f"Mất kết nối: {exc}")
#     finally:
#         conn.close()
#         print("Đã đóng kết nối.")


# def main() -> None:
#     try:
#         asyncio.run(main_async())
#     except KeyboardInterrupt:
#         print("\nClient stopped.")


# if __name__ == "__main__":
#     main()
