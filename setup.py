from setuptools import setup, find_packages

setup(
    name="my_sniffer_lib",
    version="0.1",
    packages=find_packages(),
    install_requires=[
        "scapy"
    ],
    description="Simple network sniffer library",
    author="Arif",
)