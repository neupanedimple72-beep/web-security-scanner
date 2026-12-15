from dataclasses import asdict, dataclass

# how many points each severity takes off the score
PENALTIES = {"high": 20, "medium": 10, "low": 5, "info": 0}


@dataclass
class Finding:
    id: str
    category: str      # "https", "headers", "cookies" or "disclosure"
    title: str
    severity: str      # "high", "medium", "low", "info", or "pass"
    description: str   # what this means, in plain words
    fix: str = ""      # how to fix it (empty when passed)

    @property
    def passed(self):
        return self.severity == "pass"

    def to_dict(self):
        data = asdict(self)
        data["passed"] = self.passed
        return data


def passed(id, category, title, description):
    return Finding(id, category, title, "pass", description)
