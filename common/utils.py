from dotenv import load_dotenv
import os

def loadEnv():
    ENV = os.getenv("ENV", "dev")  # 设置环境变量 RNV
    load_dotenv(f'../common/.{ENV}.env', override=True)
    load_dotenv(f'../pra/.{ENV}.env', override=True)
    load_dotenv(f'../la/.{ENV}.env', override=True)
    load_dotenv(f'../pca/.{ENV}.env', override=True)
