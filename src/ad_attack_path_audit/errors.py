"""Input errors raised for exports this tool will not parse."""


class InputError(Exception):
    """The export is missing, too large, or not a directory snapshot."""
