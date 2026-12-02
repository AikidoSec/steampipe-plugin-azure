package azure

import (
	"context"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v3"
	"github.com/turbot/steampipe-plugin-sdk/v5/grpc/proto"
	"github.com/turbot/steampipe-plugin-sdk/v5/plugin/transform"

	"github.com/turbot/steampipe-plugin-sdk/v5/plugin"
)

//// TABLE DEFINITION

func tableAzureRoleDefinition(_ context.Context) *plugin.Table {
	return &plugin.Table{
		Name:        "azure_role_definition",
		Description: "Azure Role Definition",
		Get: &plugin.GetConfig{
			KeyColumns: plugin.SingleColumn("name"),
			Hydrate:    getIamRoleDefinition,
			Tags: map[string]string{
				"service": "Microsoft.Authorization",
				"action":  "roleDefinitions/read",
			},
			IgnoreConfig: &plugin.IgnoreConfig{
				ShouldIgnoreErrorFunc: isNotFoundError([]string{"ResourceNotFound", "ResourceGroupNotFound"}),
			},
		},
		List: &plugin.ListConfig{
			Hydrate: listIamRoleDefinitions,
			Tags: map[string]string{
				"service": "Microsoft.Authorization",
				"action":  "roleDefinitions/read",
			},
		},
		Columns: azureColumns([]*plugin.Column{
			{
				Name:        "name",
				Type:        proto.ColumnType_STRING,
				Description: "The friendly name that identifies the role definition.",
			},
			{
				Name:        "id",
				Description: "Contains ID to identify a role definition uniquely.",
				Type:        proto.ColumnType_STRING,
				Transform:   transform.FromGo(),
			},
			{
				Name:        "type",
				Description: "Contains the resource type.",
				Type:        proto.ColumnType_STRING,
			},
			{
				Name:        "role_name",
				Description: "Current state of the role definition.",
				Type:        proto.ColumnType_STRING,
				Transform:   transform.FromField("Properties.RoleName"),
			},
			{
				Name:        "role_type",
				Description: "Name of the role definition.",
				Type:        proto.ColumnType_STRING,
				Transform:   transform.FromField("Properties.RoleType"),
			},
			{
				Name:        "description",
				Description: "Description of the role definition.",
				Type:        proto.ColumnType_STRING,
				Transform:   transform.FromField("Properties.Description"),
			},
			{
				Name:        "assignable_scopes",
				Description: "A list of assignable scopes for which the role definition can be assigned.",
				Type:        proto.ColumnType_JSON,
				Transform:   transform.FromField("Properties.AssignableScopes"),
			},
			{
				Name:        "permissions",
				Description: "A list of actions, which can be accessed.",
				Type:        proto.ColumnType_JSON,
				Transform:   transform.FromField("Properties.Permissions"),
			},
			{
				Name:        "title",
				Description: ColumnDescriptionTitle,
				Type:        proto.ColumnType_STRING,
				Transform:   transform.FromField("Properties.RoleName"),
			},
			{
				Name:        "akas",
				Description: ColumnDescriptionAkas,
				Type:        proto.ColumnType_JSON,
				Transform:   transform.FromField("ID").Transform(idToAkas),
			},
		}),
	}
}

//// LIST FUNCTION

func listIamRoleDefinitions(ctx context.Context, d *plugin.QueryData, _ *plugin.HydrateData) (interface{}, error) {
	session, err := GetNewSessionUpdated(ctx, d)
	if err != nil {
		plugin.Logger(ctx).Error("azure_role_definition.listIamRoleDefinitions", "session_error", err)
		return nil, err
	}

	client, err := armauthorization.NewRoleDefinitionsClient(session.Cred, session.ClientOptions)
	if err != nil {
		plugin.Logger(ctx).Error("azure_role_definition.listIamRoleDefinitions", "client_error", err)
		return nil, err
	}

	pager := client.NewListPager("/subscriptions/"+session.SubscriptionID, nil)
	for pager.More() {
		// Wait for rate limiting
		d.WaitForListRateLimit(ctx)

		page, err := pager.NextPage(ctx)
		if err != nil {
			plugin.Logger(ctx).Error("azure_role_definition.listIamRoleDefinitions", "api_error", err)
			return nil, err
		}

		for _, roleDefinition := range page.Value {
			d.StreamListItem(ctx, roleDefinition)
			// Check if context has been cancelled or if the limit has been hit (if specified)
			// if there is a limit, it will return the number of rows required to reach this limit
			if d.RowsRemaining(ctx) == 0 {
				return nil, nil
			}
		}
	}

	return nil, nil
}

//// HYDRATE FUNCTIONS

func getIamRoleDefinition(ctx context.Context, d *plugin.QueryData, h *plugin.HydrateData) (interface{}, error) {
	session, err := GetNewSessionUpdated(ctx, d)
	if err != nil {
		plugin.Logger(ctx).Error("azure_role_definition.getIamRoleDefinition", "session_error", err)
		return nil, err
	}

	client, err := armauthorization.NewRoleDefinitionsClient(session.Cred, session.ClientOptions)
	if err != nil {
		plugin.Logger(ctx).Error("azure_role_definition.getIamRoleDefinition", "client_error", err)
		return nil, err
	}

	name := d.EqualsQuals["name"].GetStringValue()
	op, err := client.Get(ctx, "/subscriptions/"+session.SubscriptionID, name, nil)
	if err != nil {
		plugin.Logger(ctx).Error("azure_role_definition.getIamRoleDefinition", "api_error", err)
		return nil, err
	}

	return op.RoleDefinition, nil
}
