from dotenv import load_dotenv
import os
def loadEnv():
    ENV = os.getenv("ENV", "dev")  # 设置环境变量 RNV
    load_dotenv(f'./.{ENV}.env', override=True)  # 确保加载环境变量
