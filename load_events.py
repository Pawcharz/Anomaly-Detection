import pandas as pd
import json

def load_raw_data(events_path='mock_database/events.json', properties_path='mock_database/properties.json'):
    """Load events and properties data from JSON files."""
    with open(events_path, 'r', encoding='utf-8') as f:
        events_data = json.load(f)
    with open(properties_path, 'r', encoding='utf-8') as f:
        properties_data = json.load(f)
    
    events_df = pd.DataFrame(events_data)
    properties_df = pd.DataFrame(properties_data)
    return events_df, properties_df

def preprocess_and_clean(events_df, properties_df):
    """Preprocess and clean datasets for security analysis."""
    # Convert MongoDB ObjectIds to strings
    id_fields = ['propertyId', 'flatId', 'hostId', 'deviceId', 'guestId', 'accessCardId']
    for field in id_fields:
        if field in events_df.columns:
            events_df[field] = events_df[field].apply(
                lambda x: x['$oid'] if isinstance(x, dict) and '$oid' in x else x
            )
    
    properties_df['_id'] = properties_df['_id'].apply(
        lambda x: x['$oid'] if isinstance(x, dict) and '$oid' in x else x
    )
    
    # Convert dates and sort chronologically
    events_df['date'] = events_df['date'].apply(
        lambda x: x['$date'] if isinstance(x, dict) and '$date' in x else x
    )
    events_df['date'] = pd.to_datetime(events_df['date'])
    events_df = events_df.sort_values('date', ascending=True).reset_index(drop=True)
    
    # Merge and filter entry/exit events only
    merged_df = events_df.merge(properties_df, left_on='propertyId', right_on='_id', how='left')
    merged_df = merged_df[merged_df['type'].str.contains('enter|leave', case=False, na=False)]
    
    # Rename key columns
    column_rename_map = {
        '_id_x': 'eventId',
        'date': 'timestamp',
        'type': 'eventType',
        'guestName': 'visitorName',
        'guestId': 'guestVisitorId',
        'deviceId': 'accessDeviceId',
        'name': 'propertyName',
        'address': 'propertyAddress',
        'securityLevel': 'propertySecurityLevel',
        'message': 'eventDescription'
    }
    merged_df = merged_df.rename(columns=column_rename_map)
    
    # Select security-relevant columns
    security_columns = [
        'eventId', 'timestamp', 'eventType', 'visitorName', 'guestVisitorId', 
        'visitorId', 'hostId', 'propertyId', 'propertyName', 'propertyAddress', 
        'flatId', 'propertySecurityLevel', 'accessDeviceId', 'entryType', 
        'leaveType', 'accessCardId', 'duration', 'eventDescription'
    ]
    
    available_columns = [col for col in security_columns if col in merged_df.columns]
    merged_df = merged_df[available_columns]
    
    return merged_df

def display_summary(merged_df):
    """Display dataset summary."""
    print(f"\nDataset Summary:")
    print(f"Events: {len(merged_df)}")
    print(f"Properties: {len(merged_df['propertyName'].unique())}")
    print(f"Date range: {merged_df['timestamp'].min()} to {merged_df['timestamp'].max()}")
    
    print(f"\nEvent types:")
    print(merged_df['eventType'].value_counts())
    
    print(f"\nProperties:")
    property_stats = merged_df.groupby(['propertyName', 'propertySecurityLevel']).size()
    for (name, level), count in property_stats.items():
        print(f"  {name} ({level}): {count} events")

def main():
    """Main pipeline for security anomaly detection data preparation."""
    events_df, properties_df = load_raw_data()
    merged_df = preprocess_and_clean(events_df, properties_df)
    display_summary(merged_df)
    return merged_df

if __name__ == "__main__":
    merged_df = main()