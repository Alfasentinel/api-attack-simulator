 from setuptools import setup
  setup(
      name="api-attack-simulator",
      version="0.1.0",
      description="Simulate API attacks against your own dev/staging endpoints",
      author="Alfasentinel Security Team",
      author_email="hello@apisentinel.io",
      url="https://github.com/alfasentinel/api-attack-simulator",
      py_modules=["api_attack_simulator"],
      entry_points={
          "console_scripts": [
              "api-attack-sim=api_attack_simulator:main",
          ]
      },
      install_requires=["requests>=2.28.0"],
      python_requires=">=3.8",
  )
