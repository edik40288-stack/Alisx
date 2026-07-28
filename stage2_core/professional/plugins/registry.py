from __future__ import annotations
from .authz import NoAuthAccess, CrossActorSameResource, ObjectIdSwap, LowRoleAccess
from .mutation import MassAssignment, MethodOverride, CSRFStrip, HTTPParameterPollution, ContentTypeConfusion, VerbTamper
from .graphql import GraphQLIntrospection, GraphQLObjectSwap
from .business import PriceAmountTamper, StateJump, UploadFileOwnership
from .web import CredentialedCORS, CachePoisonHeaders

def plugins():
    return [
        NoAuthAccess(), CrossActorSameResource(), LowRoleAccess(), ObjectIdSwap(),
        MassAssignment(), PriceAmountTamper(), StateJump(), UploadFileOwnership(),
        GraphQLIntrospection(), GraphQLObjectSwap(), MethodOverride(), CSRFStrip(),
        HTTPParameterPollution(), ContentTypeConfusion(), VerbTamper(),
        CredentialedCORS(), CachePoisonHeaders(),
    ]
