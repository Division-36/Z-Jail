from setuptools import Distribution, setup
from wheel.bdist_wheel import bdist_wheel


class BinaryDistribution(Distribution):
    """The wheel carries a Linux x86_64 binary, so it must not be
    tagged as a pure (any-platform) wheel."""

    def has_ext_modules(self):
        return True


class BinaryWheel(bdist_wheel):
    """Tag as py3-none-<platform>: the Python code is version-agnostic,
    only the bundled binary pins the platform."""

    def get_tag(self):
        _python, _abi, plat = super().get_tag()
        return "py3", "none", plat


setup(distclass=BinaryDistribution, cmdclass={"bdist_wheel": BinaryWheel})
