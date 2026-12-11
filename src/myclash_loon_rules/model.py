from dataclasses import dataclass


@dataclass(frozen=True)
class Provider:
    name: str
    behavior: str
    format: str
    url: str


@dataclass(frozen=True)
class RouteUse:
    index: int
    provider: str
    policy: str
    no_resolve: bool


@dataclass(frozen=True)
class ExplicitRule:
    index: int
    rule: str
    reachable: bool


@dataclass(frozen=True)
class Upstream:
    url: str
    sha256: str
    providers: dict[str, Provider]
    routes: tuple[RouteUse, ...]
    unreachable_routes: tuple[RouteUse, ...]
    explicit_rules: tuple[ExplicitRule, ...]
    unreachable_rules: tuple[ExplicitRule, ...]
    dns_only: tuple[str, ...]


@dataclass(frozen=True)
class RouteVariant:
    provider: str
    policy: str
    no_resolve: bool
    first_index: int
    references: tuple[int, ...]
    filename: str
    tag: str

    @property
    def output(self) -> str:
        return f"loon/{self.filename}"
